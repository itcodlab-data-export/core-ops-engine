"""Deterministic text for CHANGELOG.md, STATE.md and OVERNIGHT_CHECKPOINT.md. Returns text; writes no file."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable, Mapping, Sequence

from .ledger import Event, LedgerError

STATE_MAX_LINES = 80  # the file must stay under this
# Hex of commit-id length with a letter in it. Digits alone (dates, counts) are not a SHA below 12 characters.
COMMIT_SHA = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{7,40}\b|\b[0-9a-f]{12,40}\b", re.I)


def check_state(text: str) -> str:
    if len(text.splitlines()) >= STATE_MAX_LINES:
        raise LedgerError(f"STATE.md must be under {STATE_MAX_LINES} lines")
    if COMMIT_SHA.search(text):
        raise LedgerError("STATE.md must not contain a commit SHA (the commit would change its own content)")
    return text


def _day(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%d")


def changelog_line(event: Event) -> str:
    return f"- {_day(event.recorded_at)} {event.event_type} {event.ref}: {event.title}"


def append_changelog(existing: str, events: Iterable[Event]) -> str:
    """Existing text stays byte for byte; only lines that are not there yet are added at the end."""
    seen = set(existing.splitlines())
    fresh = [line for line in dict.fromkeys(map(changelog_line, events)) if line not in seen]
    if not fresh:
        return existing
    return existing + ("" if not existing or existing.endswith("\n") else "\n") + "\n".join(fresh) + "\n"


def _latest(events: Iterable[Event]) -> list[Event]:
    """Last event per ref, so an opened then merged PR shows once, as merged."""
    last: dict[str, Event] = {}
    for event in events:
        last.pop(event.ref, None)
        last[event.ref] = event
    return list(last.values())


def render_state(project: str, spec: str, updated: datetime, events: Sequence[Event], next_steps: Sequence[str],
                 recent: int = 20) -> str:
    lines = [f"# STATE - {project} (keep < {STATE_MAX_LINES} lines, no commit SHAs here)", "",
             f"Updated: {_day(updated)}", f"Spec baseline: {spec}", "", "## Recent",
             *(f"- {e.event_type} {e.ref}: {e.title}" for e in _latest(events)[-recent:]),
             "", "## Next", *(f"- {step}" for step in next_steps)]
    return check_state("\n".join(lines) + "\n")


def render_checkpoint(updated: datetime, events: Sequence[Event], tests: Mapping[str, int],
                      open_items: Sequence[str]) -> str:
    """Handoff for the next session. Commit SHAs are allowed here: they point at earlier commits."""
    missing = {"passed", "failed", "skipped"} - set(tests)
    if missing:
        raise LedgerError("test counts must include passed, failed and skipped")
    return "\n".join([
        "# OVERNIGHT CHECKPOINT", "", f"Updated: {_day(updated)}",
        f"Tests: {tests['passed']} passed, {tests['failed']} failed, {tests['skipped']} skipped", "", "## Events",
        *(changelog_line(e) + (f" ({e.commit_sha[:12]})" if e.commit_sha else "") for e in events),
        "", "## Open", *(f"- {item}" for item in open_items or ["none"])]) + "\n"
