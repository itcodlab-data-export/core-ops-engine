"""Shared pieces of the ultra C4 tests. Every value is invented."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from core_os import mbc
from core_os.pause_enforcement import PauseFacts
from tests import helpers

NOW = datetime(2026, 12, 31, 6, 0, tzinfo=timezone.utc)
CLEAR = PauseFacts(True, True, False, False, False, "k1.p0")
HASHES = [f"{n:064x}" for n in range(1, 10)]
REVIEW_TOKEN = "review-token-for-tests-only"

# The columns of the control plane migration (003) that the pause source reads.
CONTROL_TABLES = """
CREATE TABLE tenant_branches (branch TEXT PRIMARY KEY, tenant_id TEXT NOT NULL);
CREATE TABLE control_kill_switch (id SMALLINT PRIMARY KEY CHECK (id = 1), engaged BOOLEAN NOT NULL, version BIGINT NOT NULL DEFAULT 1);
CREATE TABLE control_channel_state (tenant_id TEXT NOT NULL, channel TEXT NOT NULL, paused BOOLEAN NOT NULL,
    version BIGINT NOT NULL DEFAULT 1, PRIMARY KEY (tenant_id, channel));
CREATE TABLE control_provider_checks (check_id BIGSERIAL PRIMARY KEY, job_id TEXT NOT NULL, result TEXT NOT NULL);
"""


def ago(**kw) -> datetime:
    return NOW - timedelta(**kw)


def sql(db, text, *args):
    with db.session() as conn:
        cur = conn.execute(text, args or None)
        return cur.fetchall() if cur.description else None


def claim(db, n: int):
    return next(j for j in mbc.claim_batch(db, "w1", 9, used_cu_hours=1.0) if j.job_id == f"job-{n}")


def ready(db, n: int = 1, **options):
    """Control tables with everything switched to "go", and one claimed job."""
    sql(db, CONTROL_TABLES)
    sql(db, "INSERT INTO control_kill_switch (id, engaged) VALUES (1, FALSE)")
    sql(db, "INSERT INTO tenant_branches VALUES ('mail-b1', 'tenant-1')")
    helpers.make_job(db, n, **options)
    return claim(db, n)


class Sink:
    def __init__(self, fail=False):
        self.events, self.fail = [], fail

    def write(self, event):
        if self.fail:
            raise OSError("disk")
        self.events.append(event)


class Source:
    """Answers one fact after the other and repeats the last."""
    def __init__(self, *facts):
        self.facts, self.asked = list(facts), []

    def read(self, job_id):
        self.asked.append(job_id)
        fact = self.facts.pop(0) if len(self.facts) > 1 else self.facts[0]
        if isinstance(fact, Exception):
            raise fact
        return fact
