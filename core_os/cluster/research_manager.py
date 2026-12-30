"""CORE-020 Part B, RM: Research Manager intake interface.

RM accepts research requests (market, niche or content research for a channel), validates them
and hands accepted ones to the Worker Brain as `research` tasks. Intake is fail closed:
unknown source kinds, PII in the request text, a frozen / disabled channel or a duplicate
are refused before anything runs. RM does no network access itself.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from .errors import ChannelUnavailableError, IntakeRejected, TaskRejected, sanitize
from .worker_brain import Task, WorkerBrain

SOURCE_KINDS = frozenset({"official_api", "owner_upload", "public_docs", "owner_notes"})
_PII = (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), re.compile(r"\+?\d[\d\s().-]{8,}\d"))
MAX_TOPIC = 200


@dataclass(frozen=True)
class ResearchRequest:
    request_id: str
    topic: str
    channel: str
    requested_by: str
    sources: tuple[str, ...]
    priority: int = 5


@dataclass(frozen=True)
class IntakeReceipt:
    request_id: str
    task_id: str
    fingerprint: str


@runtime_checkable
class ResearchIntake(Protocol):
    """The contract every research front door implements."""

    def intake(self, request: ResearchRequest) -> IntakeReceipt: ...


class ResearchManager:
    def __init__(self, brain: WorkerBrain, task_kind: str = "research") -> None:
        self._brain = brain
        self._kind = task_kind
        self._fingerprints: set[str] = set()

    @staticmethod
    def fingerprint(request: ResearchRequest) -> str:
        """Same topic + channel + sources = same research (case and spacing ignored)."""
        norm = " ".join(request.topic.lower().split())
        raw = f"{request.channel}|{norm}|{','.join(sorted(request.sources))}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def _validate(self, r: ResearchRequest) -> None:
        if not r.request_id or not r.requested_by:
            raise IntakeRejected("request_id and requested_by are required")
        topic = r.topic.strip()
        if not topic or len(topic) > MAX_TOPIC:
            raise IntakeRejected(f"topic must be 1..{MAX_TOPIC} characters")
        if any(p.search(topic) for p in _PII):
            raise IntakeRejected("topic looks like it holds contact details (PII is never accepted)")
        if not r.sources or not set(r.sources) <= SOURCE_KINDS:
            raise IntakeRejected("source kind not allowed")

    def intake(self, request: ResearchRequest) -> IntakeReceipt:
        self._validate(request)
        fp = self.fingerprint(request)
        if fp in self._fingerprints:
            raise IntakeRejected("duplicate research request")
        task_id = f"rm-{fp[:16]}"
        task = Task(task_id=task_id, kind=self._kind, channel=request.channel,
                    payload={"topic": request.topic.strip(), "sources": tuple(sorted(request.sources)),
                             "requested_by": request.requested_by}, priority=request.priority)
        try:
            self._brain.submit(task)
        except (TaskRejected, ChannelUnavailableError) as exc:
            raise IntakeRejected(sanitize(str(exc))) from None
        self._fingerprints.add(fp)
        return IntakeReceipt(request.request_id, task_id, fp)
