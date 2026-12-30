"""One place that composes the core (UPE, ledger, suppression, shield) with the optional external ports.

Core data comes from the database. Everything else comes from a port and says "not connected" until one is
wired. Values are plain dicts and dataclasses: c2_ports.py turns them into the API's models.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

import psycopg

from .. import outbox
from ..db import Database
from . import core_reads, reconcile
from .audit_store import AuditRow, AuditStore, BranchMemoryAudit, Intent
from .errors import BridgeError, NotConnected
from .ports import ADAPTER_NAMES, BACKUP_SYSTEMS, NOT_CONNECTED, AdapterReading, BackupReading, ExternalPorts, read_port

MAX_PROVIDER_CHECKS = 25  # one page load never asks the provider about more jobs than this
CHANNELS_DIR = Path(__file__).resolve().parent.parent.parent / "channels"
KV_STATES = ("HEALTHY", "DEGRADED", "DISABLED", "UNKNOWN")


@dataclass(frozen=True)
class ControlBridge:
    database: Database | None = None
    external: ExternalPorts = field(default_factory=ExternalPorts)
    audit: AuditStore = field(default_factory=BranchMemoryAudit)
    channels_dir: Path = CHANNELS_DIR
    a10_source: str | None = None                  # inbound source name of the website webhook
    review_bind: tuple[str, int] | None = None     # where the human review page listens
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    @contextmanager
    def core(self) -> Iterator[Database]:
        """The database, or a clean refusal. Driver errors can hold a DSN or row data, so they stop here."""
        if self.database is None:
            raise NotConnected()
        try:
            yield self.database
        except psycopg.Error:
            raise BridgeError("DATABASE_UNAVAILABLE") from None

    def connections(self) -> dict[str, dict[str, Any]]:
        """Which services are wired. Wired does not mean healthy: each feed reports its own failures."""
        wired: dict[str, bool] = {"core_database": self.database is not None}
        wired |= {name: getattr(self.external, name) is not None for name in ExternalPorts.__dataclass_fields__}
        wired |= {"channel_files": self.channels_dir.is_dir(), "review_bind": self.review_bind is not None}
        return {name: {"connected": on, "code": None if on else NOT_CONNECTED} for name, on in wired.items()}

    # ---------------- reads ----------------
    def overview(self) -> dict[str, Any]:
        with self.core() as db:
            switch, rows = core_reads.kill_switch(db), core_reads.platforms(db)
        dog, eac = read_port(self.external.watchdog), read_port(self.external.eac_status)
        kv = read_port(self.external.kv_status)
        sending = sum(1 for r in rows if r["sending"])
        return {
            "kill_switch": switch,
            "neon_used_cu_hours": read_port(self.external.neon_used_cu_hours).value,
            "eac": eac.value,
            "watchdog": dog.value,
            "watchdog_code": dog.code,
            "channels": {"active": sending, "paused": len(rows) - sending, "total": len(rows)},
            "kv_cache": kv.value if kv.value in KV_STATES else "UNKNOWN",
        }

    def gate_state(self) -> dict[str, Any]:
        with self.core() as db:
            rows, rollout = core_reads.platforms(db), core_reads.waves(db)
        return {
            "deliverability": tuple(read_port(self.external.deliverability).value or ()),
            "rollout": rollout,
            "channels": [{"channel": r["platform"], "paused": r["all_frozen"], "since": r["frozen_since"],
                          "reason": "FROZEN " + ", ".join(r["frozen"]) if r["frozen"] else None} for r in rows],
        }

    def reconciliation(self, limit: int = 100) -> dict[str, Any]:
        with self.core() as db:
            data = core_reads.reconciliation(db, limit)
        for n, item in enumerate(data["queue"]):  # the database session is closed before the provider is asked
            port = self.external.provider_check if n < MAX_PROVIDER_CHECKS else None
            item["provider_check"] = reconcile.provider_check(port, item["job_id"], item["idempotency_key"])
        return data

    def channels(self) -> dict[str, Any]:
        with self.core() as db:
            rows = core_reads.accounts(db)
        found = {a.adapter: a for a in read_port(self.external.adapters).value or ()}
        return {"channels": rows, "adapters": [found.get(n) or AdapterReading(n, "UNKNOWN") for n in ADAPTER_NAMES]}

    def ops(self) -> dict[str, Any]:
        with self.core() as db:
            data = core_reads.ops(db, self.a10_source)
        found = {b.system: b for b in read_port(self.external.backups).value or ()}
        return {**data, "backups": [found.get(s) or BackupReading(s, "UNKNOWN", None) for s in BACKUP_SYSTEMS]}

    # ---------------- writes ----------------
    def set_kill_switch(self, engaged: bool, intent: Intent) -> AuditRow:
        """The outbox event and the audit row commit together. push() then sends it to the EAC."""
        with self.core() as db, db.session() as conn:
            outbox.emit(conn, "eac.kill_switch", {"on": engaged})
            return self.audit.record(conn, intent)

    def push(self) -> bool:
        return read_port(self.external.sync_push).value is True

    def resolve(self, job_id: str, key: str, action: str, intent: Intent) -> reconcile.Resolution:
        with self.core() as db:
            return reconcile.resolve(db, self.audit, self.external.provider_check, job_id, key, action, intent)

    def record(self, intent: Intent) -> AuditRow:
        with self.core() as db, db.session() as conn:
            return self.audit.record(conn, intent)
