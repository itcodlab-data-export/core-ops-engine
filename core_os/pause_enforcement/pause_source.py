"""Reads the pause facts of one job from the control plane tables (migrations 003 and 004 of the control plane PR).

control_kill_switch: no row = never set = unknown = blocked, so it has to be set to "off" once before the first send.
control_channel_state: no row = this channel was never paused. A branch without a tenant is unknown = blocked.
A missing table or a database error is unknown as well.
"""
from __future__ import annotations

from typing import Protocol

import psycopg

from ..db import Database
from .pause_gate import PauseFacts

_SQL = """
SELECT j.job_id, t.tenant_id, k.engaged, k.version AS kill_version, COALESCE(s.paused, FALSE) AS paused,
       COALESCE(s.version, 0) AS pause_version,
       EXISTS (SELECT 1 FROM mbc_jobs r
                 JOIN LATERAL (SELECT c.result FROM control_provider_checks c WHERE c.job_id = r.job_id
                                ORDER BY c.check_id DESC LIMIT 1) latest ON TRUE
                WHERE r.account_id = j.account_id
                  AND ((r.state = 'ABORTED' AND latest.result = 'SENT')
                    OR (r.state = 'CONFIRMED' AND latest.result = 'NOT_SENT'))) AS conflict
  FROM (SELECT 1) one
  LEFT JOIN control_kill_switch k ON k.id = 1
  LEFT JOIN mbc_jobs j ON j.job_id = %s
  LEFT JOIN tenant_branches t ON t.branch = j.branch
  LEFT JOIN control_channel_state s ON s.tenant_id = t.tenant_id AND s.channel = j.platform
"""


class PauseSource(Protocol):
    def read(self, job_id: str) -> PauseFacts | None: ...


class SqlPauseSource:
    def __init__(self, db: Database) -> None:
        self._db = db

    def read(self, job_id: str) -> PauseFacts | None:
        try:
            with self._db.session() as conn:
                row = conn.execute(_SQL, (job_id,)).fetchone()
        except psycopg.Error:
            return None
        return PauseFacts(job_known=row["job_id"] is not None, tenant_known=row["tenant_id"] is not None,
                          kill_switch=row["engaged"], channel_paused=row["paused"], evidence_conflict=row["conflict"],
                          state_version=f"k{row['kill_version'] or 0}.p{row['pause_version']}")
