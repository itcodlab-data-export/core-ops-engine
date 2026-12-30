from __future__ import annotations

import dataclasses
import threading

import pytest

from core_os.hitl import AuditLog, HitlGate, TicketExpiredError, TicketState


def test_ttl_boundary_15_minutes(gate, open_ticket, release, fake_clock):
    t = open_ticket()
    fake_clock.advance(899.999)
    assert gate.sweep() == () and release.calls == []
    fake_clock.advance(0.001)
    (expired,) = gate.sweep()
    assert expired.ticket_id == t.ticket_id and expired.state is TicketState.EXPIRED_AUTO_ABORT
    assert expired.reason == "ttl" and release.calls == [t.ticket_id]


def test_in_review_tickets_also_auto_abort_and_token_burns(gate, open_ticket, issuer, release, fake_clock):
    t = open_ticket()
    gate.begin_review(t.ticket_id, reviewer="rev-1")
    fake_clock.advance(900)
    assert [x.ticket_id for x in gate.sweep()] == [t.ticket_id]
    assert not issuer.has_pending(t.ticket_id) and release.calls == [t.ticket_id]


def test_sweep_order_is_deterministic(gate, open_ticket, release, fake_clock):
    ids = []
    for i in range(4):
        ids.append(open_ticket(action_key=f"act-{i}").ticket_id)
        fake_clock.advance(10)
    fake_clock.advance(900)
    assert [t.ticket_id for t in gate.sweep()] == ids
    assert release.calls == ids


def test_sweep_is_idempotent_and_skips_closed(gate, open_ticket, release, fake_clock):
    live = open_ticket(action_key="act-live")
    approved = open_ticket(action_key="act-ok")
    gate.approve(approved.ticket_id, token=gate.begin_review(approved.ticket_id, reviewer="rev-1"),
                 reviewer="rev-1")
    fake_clock.advance(2000)
    assert [t.ticket_id for t in gate.sweep()] == [live.ticket_id]
    n = len(gate.audit.events)
    assert gate.sweep() == () and len(gate.audit.events) == n
    assert release.calls == [live.ticket_id]
    assert gate.get(approved.ticket_id).state is TicketState.APPROVED


@pytest.mark.parametrize("action", ["approve", "abort", "begin_review"])
def test_late_action_auto_aborts_without_waiting_for_sweep(gate, open_ticket, release, fake_clock, action):
    t = open_ticket()
    token = gate.begin_review(t.ticket_id, reviewer="rev-1")
    fake_clock.advance(900)
    calls = {"approve": lambda: gate.approve(t.ticket_id, token=token, reviewer="rev-1"),
             "abort": lambda: gate.abort(t.ticket_id, actor="rev-1", reason="r"),
             "begin_review": lambda: gate.begin_review(t.ticket_id, reviewer="rev-1")}
    with pytest.raises(TicketExpiredError):
        calls[action]()
    assert gate.get(t.ticket_id).state is TicketState.EXPIRED_AUTO_ABORT
    assert release.calls == [t.ticket_id]
    with pytest.raises(TicketExpiredError):
        calls[action]()
    assert gate.sweep() == () and release.calls == [t.ticket_id]


def test_failed_release_is_retried_until_it_succeeds(gate, open_ticket, release, fake_clock):
    t = open_ticket()
    release.fail_next = 2
    fake_clock.advance(900)
    gate.sweep()
    assert release.calls == [] and gate.pending_releases() == (t.ticket_id,)
    gate.sweep()
    assert release.calls == []
    gate.sweep()
    assert release.calls == [t.ticket_id] and gate.pending_releases() == ()
    events = [e.event for e in gate.audit.for_ticket(t.ticket_id)]
    assert events.count("LOCK_RELEASE_FAILED") == 2 and events[-1] == "LOCKS_RELEASED"
    gate.sweep()
    assert release.calls == [t.ticket_id]


def test_failed_release_on_abort_is_retried_by_sweep(gate, open_ticket, release):
    t = open_ticket()
    release.fail_next = 1
    assert gate.abort(t.ticket_id, actor="rev-1", reason="r").state is TicketState.ABORTED
    assert release.calls == [] and gate.pending_releases() == (t.ticket_id,)
    assert gate.sweep() == ()
    assert release.calls == [t.ticket_id]


def test_concurrent_sweeps_release_exactly_once(issuer, fake_clock, release):
    gate = HitlGate(issuer, clock=fake_clock)
    ids = [gate.open("CONSENT_CONFLICT", tenant_id="tenant-a", subject_ref="s", action_key=f"a{i}",
                     release_locks=release).ticket_id for i in range(25)]
    fake_clock.advance(900)
    barrier = threading.Barrier(8)

    def run():
        barrier.wait()
        gate.sweep()

    threads = [threading.Thread(target=run) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert sorted(release.calls) == sorted(ids)


def test_audit_trail_is_immutable_and_tamper_evident(gate, open_ticket, fake_clock):
    t = open_ticket()
    gate.begin_review(t.ticket_id, reviewer="rev-1")
    fake_clock.advance(900)
    gate.sweep()
    events = gate.audit.events
    assert isinstance(events, tuple) and gate.audit.verify()
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    with pytest.raises(dataclasses.FrozenInstanceError):
        events[0].actor = "someone-else"  # type: ignore[misc]
    forged = (events[0], dataclasses.replace(events[1], actor="someone-else"), *events[2:])
    assert not gate.audit.verify(forged)
    dropped = (events[0], *events[2:])
    assert not gate.audit.verify(dropped)
    assert gate.audit.verify()


def test_audit_log_starts_empty_and_verifies():
    log = AuditLog()
    assert log.events == () and log.verify()
