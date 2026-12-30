"""Virtual-clock model of the PR #1 execution core, for the accelerated soak.

Real pieces used as-is: core_os.eac.InMemoryEAC (the reference EAC that mirrors the Worker
contract: watermark lag, suppression, locks, fencing), core_os.upe.idempotency_key and
core_os.mbc.Job. Modelled here: the Neon side (queue fencing, global_suppression + version
counter, idempotency_keys, execution_ledger), because the real tables run on Neon's own now()
and cannot be driven by a virtual 336 h clock. The real UPE is chaos-tested on Postgres in
tests/soak_chaos. Delivery goes to an in-memory log; nothing leaves the process.

`defects` deliberately breaks one guard so the scorecard can prove it turns NO_GO.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from ..eac import InMemoryEAC, verdict_of
from ..errors import EACUnavailable
from ..mbc import Job
from ..upe import idempotency_key

DEFECTS = {"skip_idempotency", "skip_suppression_recheck", "blind_retry_unknown", "ignore_cu_guard"}
LOCK_TTL_MS = 240_000


def synthetic_contact(n: int) -> str:
    return hashlib.sha256(f"soak-contact-{n}".encode()).hexdigest()


@dataclass
class Delivery:
    tick: int
    hour: int
    job_id: str
    ikey: str
    contact_hmac: str
    context: dict


@dataclass
class SimCore:
    defects: frozenset = frozenset()
    now_ms: int = 0
    suppression_version: int = 0
    suppressed_at: dict = field(default_factory=dict)      # contact -> tick when Neon suppressed it
    keys: dict = field(default_factory=dict)               # ikey -> state
    job_keys: dict = field(default_factory=dict)           # job_id -> ikey
    ledger: list = field(default_factory=list)             # (job_id, from, to)
    deliveries: list = field(default_factory=list)
    unknown_since: dict = field(default_factory=dict)      # ikey -> hour
    resolved_after_h: list = field(default_factory=list)   # hours each UNKNOWN stayed open
    tick: int = 0                                          # total order of events inside an hour

    def __post_init__(self) -> None:
        if not set(self.defects) <= DEFECTS:
            raise ValueError("unknown defect")
        self.eac = InMemoryEAC(clock_ms=lambda: self.now_ms)

    def heartbeat(self) -> None:
        """Outbox flush: pushes watermark, version and every Neon suppression to EAC."""
        self.eac.sync({"watermark_ms": self.now_ms, "suppression_version": self.suppression_version,
                       "suppress": sorted(self.suppressed_at)})

    def make_job(self, n: int) -> Job:
        return Job(f"soak-job-{n}", "soak-b1", "soak-acct", f"sp-{n}", synthetic_contact(n), "US", "mail",
                   "mail", "send", "QUEUED", 1, None, None, {"template": "t1", "seq": n})

    def authorize(self, job: Job) -> tuple[str, int | None]:
        if job.contact_hmac in self.suppressed_at:
            return "DENY", None
        self.eac.sync({"watermark_ms": self.eac.state.watermark_ms or 0,
                       "suppression_version": self.suppression_version,
                       "locks_upsert": [{"prospect_key": job.prospect_key, "job_id": job.job_id,
                                         "fencing_token": job.fencing_token,
                                         "expires_at_ms": self.now_ms + LOCK_TTL_MS}]})
        return "ALLOW", self.suppression_version

    def takeover(self, job: Job) -> Job:
        """A second worker reclaims the job: fencing token bumps, EAC lock follows."""
        newer = Job(**{**job.__dict__, "fencing_token": job.fencing_token + 1})
        self.authorize(newer)
        return newer

    def opt_out(self, contact_hmac: str) -> None:
        """Lands in Neon at once; EAC only learns it at the next heartbeat (outbox lag)."""
        self.tick += 1
        self.suppressed_at.setdefault(contact_hmac, self.tick)
        self.suppression_version += 1

    def dispatch(self, job: Job, permit_version: int, current_token: int, hour: int, context: dict, *,
                 race_opt_out: bool = False, crash: str | None = None) -> str:
        if job.fencing_token != current_token:
            return "STALE"
        try:
            verdict, _ = verdict_of(self.eac.revalidate({
                "job_id": job.job_id, "prospect_key": job.prospect_key, "contact_hmac": job.contact_hmac,
                "fencing_token": job.fencing_token, "suppression_version": permit_version}))
        except EACUnavailable:
            verdict = "HOLD"
        if verdict != "ALLOW":
            return verdict
        if race_opt_out:
            self.opt_out(job.contact_hmac)          # T-1s passed, opt-out commits before the final gate
        if "skip_suppression_recheck" not in self.defects:
            if job.contact_hmac in self.suppressed_at:
                return "DENY"
            if self.suppression_version != permit_version:
                return "HOLD"
        ikey = idempotency_key(job)
        self.job_keys[job.job_id] = ikey
        if ikey in self.keys and "skip_idempotency" not in self.defects:
            return "DUPLICATE_REFUSED"
        self.keys[ikey] = "DISPATCHING"
        if crash != "before_send":
            self._deliver(hour, job, ikey, context)
        if crash:
            self.keys[ikey] = "UNKNOWN"
            self.unknown_since[ikey] = hour
            if "blind_retry_unknown" in self.defects:
                self._deliver(hour, job, ikey, context)
            return "UNKNOWN"
        self.keys[ikey] = "ACCEPTED"
        return "ACCEPTED"

    def _deliver(self, hour: int, job: Job, ikey: str, context: dict) -> None:
        self.tick += 1
        self.deliveries.append(Delivery(self.tick, hour, job.job_id, ikey, job.contact_hmac, dict(context)))

    def reconcile(self, hour: int) -> list[str]:
        """Provider sent check: UNKNOWN -> CONFIRMED (it was sent) or ABORTED. Zero resends."""
        sent = {d.ikey for d in self.deliveries}
        done = []
        for ikey in sorted(self.unknown_since):
            self.keys[ikey] = "CONFIRMED" if ikey in sent else "ABORTED"
            self.resolved_after_h.append(hour - self.unknown_since[ikey])
            done.append(ikey)
        self.unknown_since.clear()
        return done
