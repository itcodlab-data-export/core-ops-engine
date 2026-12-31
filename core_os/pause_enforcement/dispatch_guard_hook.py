"""Puts the pause gate into UPE without changing UPE.

UPE asks its EAC client right before every send and holds the job unless the answer is ALLOW. PauseAwareEAC wraps
that client: the pause gate runs after the EAC said ALLOW, as the last question before the final transaction. A
wrapper around provider.send would be wrong: UPE treats any error there as "maybe sent" and starts reconciliation.

GuardedUPE also asks before authorizing, so a paused job takes no prospect lock and no permit. It always wraps the
client itself; there is no way to build one without the gate. Held jobs go back to the queue with upe.retry().
"""
from __future__ import annotations

from typing import Any, Mapping

import psycopg

from .. import mbc
from ..eac import EACClient, verdict_of
from ..errors import CoreOSError
from ..mbc import Job
from ..upe import UPE, Decision
from .event_sink import EventSink, GuardEvent
from .pause_gate import GateDecision, PauseFacts, evaluate
from .pause_source import PauseSource


class UnguardedDispatchError(CoreOSError):
    """This UPE could send without asking the pause gate."""


def check(source: PauseSource, events: EventSink, job_id: str, fencing_token: int, stage: str) -> GateDecision:
    """Read, decide, record. A yes that cannot be recorded becomes a no; a no stays a no."""
    try:
        facts = source.read(job_id)
    except Exception:  # noqa: BLE001 - whatever went wrong, the state is unknown
        facts = None
    decision = evaluate(facts)
    version = facts.state_version if isinstance(facts, PauseFacts) else "none"
    try:
        events.write(GuardEvent(job_id, fencing_token, stage, decision.allowed, decision.code, version))
    except Exception:  # noqa: BLE001
        return GateDecision(False, "PAUSE_AUDIT_UNAVAILABLE") if decision.allowed else decision
    return decision


class PauseAwareEAC:
    """An EACClient. sync() passes through; revalidate() can only become stricter."""

    def __init__(self, inner: EACClient, source: PauseSource, events: EventSink) -> None:
        self._inner, self._source, self._events = inner, source, events

    def __repr__(self) -> str:
        return "PauseAwareEAC()"

    def sync(self, payload: Mapping[str, Any]) -> None:
        self._inner.sync(payload)

    def revalidate(self, req: Mapping[str, Any]) -> dict[str, str]:
        answer = self._inner.revalidate(req)
        if verdict_of(answer)[0] != "ALLOW":
            return answer
        decision = check(self._source, self._events, str(req["job_id"]), int(req["fencing_token"]), "DISPATCH")
        return answer if decision.allowed else {"verdict": "HOLD", "reason": decision.code}


class GuardedUPE(UPE):
    def __init__(self, db: Any, eac: EACClient, *, source: PauseSource, events: EventSink, **options: Any) -> None:
        super().__init__(db, PauseAwareEAC(eac, source, events), **options)
        self._source, self._events = source, events

    def authorize(self, job: Job) -> Decision:
        decision = check(self._source, self._events, job.job_id, job.fencing_token, "AUTHORIZE")
        if decision.allowed:
            return super().authorize(job)
        rule = f"PAUSE:{decision.code}"
        try:
            with self.db.session() as conn:
                mbc.assert_fence(conn, job.job_id, job.fencing_token)
                conn.execute("INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction) "
                             "VALUES (%s,'HOLD',%s,%s)", (job.job_id, rule, str(job.jurisdiction or "UNKNOWN").upper()))
                mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "HELD", mbc.PRE_DISPATCH_STATES,
                                     require_live_lease=False)
        except psycopg.Error:
            return Decision("HOLD", "NEON_UNAVAILABLE")  # nothing was sent; the lease runs out by itself
        return Decision("HOLD", rule)


def assert_guarded(upe: UPE) -> UPE:
    """For the start-up code: refuse to run a sender whose UPE does not ask the pause gate."""
    if not isinstance(getattr(upe, "eac", None), PauseAwareEAC):
        raise UnguardedDispatchError("this UPE has no pause gate")
    return upe
