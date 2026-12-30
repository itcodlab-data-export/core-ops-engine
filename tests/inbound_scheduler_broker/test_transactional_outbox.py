"""Transactional outbox: atomic commit, dedup, idempotent consumers, bounded retries, DLQ."""
from __future__ import annotations

import pytest

from core_os.inbound.event_processor import HARD, OPT_OUT, EventProcessor
from core_os.inbound.transactional_outbox import (DLQ, DONE, PENDING, Draft, IdempotentConsumer, OutboxDispatcher,
                                                  OutboxStore, SuppressionMirror)

from .helpers import NOW, contact, event, source_keys


def test_commit_is_all_or_nothing():
    store = OutboxStore()
    good = Draft("account_hold", {"account_id": "a"}, "k1")
    with pytest.raises(ValueError):
        store.commit([good, Draft("account_hold", {"x": object()}, "k2")])  # not JSON
    with pytest.raises(ValueError):
        store.commit([good, Draft("account_hold", {}, "")])  # no dedup key
    assert store.messages == {} and store.next_id == 1
    assert store.commit([good]) == [1]


def test_commit_dedups_by_key_and_copies_payload():
    store = OutboxStore()
    payload = {"account_id": "a"}
    first = store.commit([Draft("account_hold", payload, "hold:a")])
    payload["account_id"] = "changed-after-commit"
    again = store.commit([Draft("account_hold", payload, "hold:a")])
    assert first == again == [1] and store.messages[1].payload == {"account_id": "a"}


def test_dispatch_delivers_in_order_and_marks_done():
    store, seen = OutboxStore(), []
    store.commit([Draft("account_hold", {"account_id": str(i)}, f"h{i}") for i in range(3)])
    report = OutboxDispatcher(store, {"account_hold": lambda m: seen.append(m.id)}).run_once()
    assert report.delivered == (1, 2, 3) and seen == [1, 2, 3]
    assert [m.status for m in store.messages.values()] == [DONE] * 3
    assert OutboxDispatcher(store, {"account_hold": seen.append}).run_once().delivered == ()


def test_bounded_retries_then_dlq_without_error_text():
    store = OutboxStore()
    store.commit([Draft("account_hold", {"account_id": "a"}, "h")])

    def down(msg):
        raise ConnectionError("downstream says token=" + "t" * 30)

    d = OutboxDispatcher(store, {"account_hold": down}, max_attempts=3)
    assert d.run_once().retried == (1,)
    assert d.run_once().retried == (1,)
    assert d.run_once().dead_lettered == (1,)
    msg = store.messages[1]
    assert msg.status == DLQ and msg.attempts == 3 and msg.last_error == "ConnectionError"
    assert d.run_once().dead_lettered == () and msg.attempts == 3  # DLQ is quarantined, not retried


def test_dlq_requeue_and_recovery():
    store, calls = OutboxStore(), []
    store.commit([Draft("account_hold", {"account_id": "a"}, "h")])
    flaky = {"fail": True}

    def consumer(msg):
        calls.append(msg.id)
        if flaky["fail"]:
            raise TimeoutError

    d = OutboxDispatcher(store, {"account_hold": consumer}, max_attempts=1)
    assert d.run_once().dead_lettered == (1,)
    assert store.requeue(1) and not store.requeue(1) and not store.requeue(99)
    flaky["fail"] = False
    assert d.run_once().delivered == (1,) and store.messages[1].status == DONE


def test_topic_without_consumer_goes_to_dlq():
    store = OutboxStore()
    store.commit([Draft("sequence_stop", {"contact_hmac": contact("x")}, "s")])
    report = OutboxDispatcher(store, {}, max_attempts=1).run_once()
    assert report.dead_lettered == (1,) and store.messages[1].last_error == "LookupError"


def test_idempotent_consumer_applies_once():
    applied = []
    consumer = IdempotentConsumer(lambda m: applied.append(m.dedup_key))
    store = OutboxStore()
    store.commit([Draft("account_hold", {"account_id": "a"}, "h")])
    msg = store.messages[1]
    consumer(msg)
    consumer(msg)
    assert applied == ["h"]


def test_idempotent_consumer_retries_after_failure():
    attempts = []

    def handler(m):
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError

    consumer = IdempotentConsumer(handler)
    store = OutboxStore()
    store.commit([Draft("account_hold", {"account_id": "a"}, "h")])
    with pytest.raises(RuntimeError):
        consumer(store.messages[1])
    consumer(store.messages[1])
    consumer(store.messages[1])
    assert len(attempts) == 2


def test_end_to_end_suppression_push_is_monotonic_downstream():
    keys = source_keys()
    proc = EventProcessor(keys, clock=lambda: NOW)
    for i in range(3):
        proc.process(event(keys, HARD if i % 2 else OPT_OUT, "mail_provider", {"contact_hmac": contact(str(i))},
                           event_id=f"e{i}"))
    mirror, released = SuppressionMirror(), []
    d = OutboxDispatcher(proc.outbox, {"suppression_push": IdempotentConsumer(mirror),
                                       "prospect_lock_release": IdempotentConsumer(lambda m: released.append(1))})
    d.run_once()
    assert mirror.version == 3 and len(mirror.contacts) == 3 and len(released) == 2
    assert proc.outbox.with_status(PENDING) == []


def test_mirror_rejects_stale_version():
    mirror = SuppressionMirror()
    store = OutboxStore()
    store.commit([Draft("suppression_push", {"contact_hmac": contact("a"), "suppression_version": 5}, "a"),
                  Draft("suppression_push", {"contact_hmac": contact("b"), "suppression_version": 4}, "b")])
    for m in store.messages.values():
        mirror(m)
    assert mirror.version == 5 and mirror.stale_rejected == 1


@pytest.mark.parametrize("n", [0, 21])
def test_max_attempts_bounds(n):
    with pytest.raises(ValueError):
        OutboxDispatcher(OutboxStore(), {}, max_attempts=n)
