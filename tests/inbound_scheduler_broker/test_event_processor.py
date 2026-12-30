"""Closed inbound loop: validation, dedup, the six event classes, atomicity."""
from __future__ import annotations

from datetime import timedelta

import pytest

from core_os.errors import InboundRejected
from core_os.inbound import event_handlers
from core_os.inbound.event_processor import (HARD, OPT_OUT, RECONCILED, REPLY, SECURITY, SOFT, EventProcessor,
                                             InboundState)
from core_os.inbound.transactional_outbox import Draft

from .helpers import NOW, contact, event, source_keys


@pytest.fixture()
def keys():
    return source_keys()


@pytest.fixture()
def proc(keys):
    return EventProcessor(keys, clock=lambda: NOW)


def _topics(proc):
    return [m.topic for _, m in sorted(proc.outbox.messages.items())]


def test_duplicate_event_id_is_processed_once(proc, keys):
    ev = event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("a")}, event_id="ev-1")
    first, second = proc.process(ev), proc.process(ev)
    assert first.status == "PROCESSED" and first.action == "suppressed"
    assert second.status == "DUPLICATE" and second.outbox_ids == ()
    assert proc.state.suppression_version == 1 and len(proc.outbox.messages) == 2


def test_hard_bounce_suppresses_immediately(proc, keys):
    c = contact("h")
    r = proc.process(event(keys, HARD, "mail_provider", {"contact_hmac": c}, event_id="hb-1"))
    assert r.action == "suppressed" and proc.state.suppressed[c] == "HARD_BOUNCE"
    assert _topics(proc) == ["suppression_push"]
    msg = proc.outbox.messages[r.outbox_ids[0]]
    assert msg.payload == {"contact_hmac": c, "reason": "HARD_BOUNCE", "suppression_version": 1}


def test_soft_bounce_three_strike_backoff_then_suppression(proc, keys):
    c = contact("s")
    expected = [timedelta(hours=4), timedelta(hours=24), timedelta(hours=72)]
    for i, delay in enumerate(expected, 1):
        ts = NOW - timedelta(minutes=10 * (4 - i))
        r = proc.process(event(keys, SOFT, "mail_provider", {"contact_hmac": c}, event_id=f"sb-{i}", ts=ts))
        assert r.action == f"soft_bounce_strike_{i}"
        assert proc.state.next_eligible_at[c] == ts + delay
        assert c not in proc.state.suppressed
    r = proc.process(event(keys, SOFT, "mail_provider", {"contact_hmac": c}, event_id="sb-4"))
    assert r.action == "suppressed" and proc.state.suppressed[c] == "SOFT_BOUNCE_EXHAUSTED"
    r = proc.process(event(keys, SOFT, "mail_provider", {"contact_hmac": c}, event_id="sb-5"))
    assert r.action == "already_suppressed" and proc.state.soft_strikes[c] == 4


def test_cooldown_never_moves_backwards(proc, keys):
    c = contact("late")
    proc.process(event(keys, SOFT, "mail_provider", {"contact_hmac": c}, event_id="s1", ts=NOW))
    proc.process(event(keys, SOFT, "mail_provider", {"contact_hmac": c}, event_id="s2", ts=NOW - timedelta(days=2)))
    assert proc.state.next_eligible_at[c] == NOW + timedelta(hours=4)


def test_reply_stops_sequence_suppresses_and_releases_lock(proc, keys):
    c = contact("r")
    r = proc.process(event(keys, REPLY, "social_provider", {"contact_hmac": c}, event_id="rp-1"))
    assert r.action == "suppressed" and c in proc.state.stopped_sequences
    assert _topics(proc) == ["sequence_stop", "suppression_push", "prospect_lock_release"]


def test_opt_out_after_reply_bumps_nothing_but_still_releases(proc, keys):
    c = contact("ro")
    proc.process(event(keys, REPLY, "mail_provider", {"contact_hmac": c}, event_id="rp-2"))
    r = proc.process(event(keys, OPT_OUT, "website_form", {"contact_hmac": c}, event_id="oo-2"))
    assert r.action == "already_suppressed" and proc.state.suppression_version == 1
    assert _topics(proc)[-1] == "prospect_lock_release"


def test_suppression_version_is_monotonic_across_contacts(proc, keys):
    for i in range(5):
        proc.process(event(keys, OPT_OUT, "operator", {"contact_hmac": contact(str(i))}, event_id=f"o{i}"))
    versions = [m.payload["suppression_version"] for m in proc.outbox.with_status("PENDING")
                if m.topic == "suppression_push"]
    assert versions == [1, 2, 3, 4, 5]


def test_security_alert_holds_account_once(proc, keys):
    r1 = proc.process(event(keys, SECURITY, "operator", {"account_id": "acct-7"}, event_id="sa-1"))
    r2 = proc.process(event(keys, SECURITY, "mail_provider", {"account_id": "acct-7"}, event_id="sa-2"))
    assert (r1.action, r2.action) == ("account_held", "already_held")
    assert proc.state.held_accounts == {"acct-7"} and _topics(proc) == ["account_hold"]


@pytest.mark.parametrize("start", ["UNKNOWN", "RECONCILIATION_REQUIRED"])
@pytest.mark.parametrize("sent,final", [(True, "SENT_CONFIRMED"), (False, "NOT_SENT")])
def test_provider_sent_check_resolves_unknown(keys, start, sent, final):
    proc = EventProcessor(keys, state=InboundState(executions={"ex-1": start}), clock=lambda: NOW)
    r = proc.process(event(keys, RECONCILED, "provider_sent_check", {"execution_id": "ex-1", "sent": sent},
                           event_id="pc-1"))
    assert r.action == f"reconciled_{final.lower()}" and proc.state.executions["ex-1"] == final
    again = proc.process(event(keys, RECONCILED, "provider_sent_check", {"execution_id": "ex-1", "sent": sent},
                               event_id="pc-2"))
    assert again.action == "already_resolved"
    with pytest.raises(InboundRejected, match="resolved differently"):
        proc.process(event(keys, RECONCILED, "provider_sent_check", {"execution_id": "ex-1", "sent": not sent},
                           event_id="pc-3"))


def test_reconcile_unknown_execution_or_bad_flag_rejected(proc, keys):
    with pytest.raises(InboundRejected, match="unknown execution"):
        proc.process(event(keys, RECONCILED, "provider_sent_check", {"execution_id": "nope", "sent": True},
                           event_id="pc-x"))
    with pytest.raises(InboundRejected, match="true or false"):
        proc.process(event(keys, RECONCILED, "provider_sent_check", {"execution_id": "nope", "sent": "yes"},
                           event_id="pc-y"))


@pytest.mark.parametrize("etype,source", [(HARD, "social_provider"), (SOFT, "operator"),
                                          (RECONCILED, "mail_provider"), (REPLY, "website_form")])
def test_source_not_allowed_for_type_rejected(proc, keys, etype, source):
    with pytest.raises(InboundRejected, match="source not allowed"):
        proc.process(event(keys, etype, source, {"contact_hmac": contact("x")}, event_id="bad-src"))


def test_unknown_type_and_unkeyed_source_rejected(keys):
    proc = EventProcessor({"mail_provider": keys["mail_provider"]}, clock=lambda: NOW)
    with pytest.raises(InboundRejected, match="unknown event type"):
        proc.process(event(keys, "a10_lead", "mail_provider", {}, event_id="t1"))
    with pytest.raises(InboundRejected, match="source not allowed"):
        proc.process(event(keys, OPT_OUT, "operator", {"contact_hmac": contact("k")}, event_id="t2"))


def test_bad_signature_or_tampered_payload_rejected(proc, keys):
    ev = event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("t")}, event_id="sig-1")
    ev["payload"] = {"contact_hmac": contact("other")}
    with pytest.raises(InboundRejected, match="bad signature"):
        proc.process(ev)
    forged = event({"mail_provider": b"x" * 32}, OPT_OUT, "mail_provider", {"contact_hmac": contact("t")},
                   event_id="sig-2")
    with pytest.raises(InboundRejected, match="bad signature"):
        proc.process(forged)
    assert proc.state.seen_events == set()


@pytest.mark.parametrize("delta,ok", [(timedelta(minutes=5), True), (timedelta(minutes=5, seconds=1), False),
                                      (-timedelta(days=7), True), (-timedelta(days=7, seconds=1), False)])
def test_timestamp_skew_guard(proc, keys, delta, ok):
    ev = event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("ts")}, event_id="ts-1", ts=NOW + delta)
    if ok:
        assert proc.process(ev).status == "PROCESSED"
    else:
        with pytest.raises(InboundRejected, match="skew"):
            proc.process(ev)


def test_naive_or_garbage_timestamp_rejected(proc, keys):
    ev = event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("n")}, event_id="n1",
               ts=NOW.replace(tzinfo=None))
    with pytest.raises(InboundRejected, match="timezone"):
        proc.process(ev)
    ev = event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("n")}, event_id="n2")
    ev["event_ts"] = "yesterday"
    with pytest.raises(InboundRejected):
        proc.process(ev)


@pytest.mark.parametrize("payload", [{}, {"contact_hmac": "someone@example.com"}, {"contact_hmac": "ABC"}])
def test_contact_must_be_an_hmac_never_raw(proc, keys, payload):
    with pytest.raises(InboundRejected):
        proc.process(event(keys, OPT_OUT, "mail_provider", payload, event_id="c-1"))


def test_rejected_event_is_not_marked_seen(proc, keys):
    bad = event(keys, OPT_OUT, "mail_provider", {}, event_id="retry-me")
    with pytest.raises(InboundRejected):
        proc.process(bad)
    good = event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("g")}, event_id="retry-me")
    assert proc.process(good).status == "PROCESSED"


def test_failure_mid_handler_leaves_state_and_outbox_untouched(proc, keys, monkeypatch):
    proc.process(event(keys, OPT_OUT, "mail_provider", {"contact_hmac": contact("base")}, event_id="b0"))
    before_state, before_outbox = repr(proc.state), dict(proc.outbox.messages)
    real = event_handlers.HANDLERS[REPLY]

    def exploding(s, drafts, p, ts, eid):
        real(s, drafts, p, ts, eid)  # mutates the staged copy and queues drafts...
        raise RuntimeError("crash after partial work")

    monkeypatch.setitem(event_handlers.HANDLERS, REPLY, exploding)
    with pytest.raises(RuntimeError):
        proc.process(event(keys, REPLY, "mail_provider", {"contact_hmac": contact("r2")}, event_id="b1"))
    assert repr(proc.state) == before_state and proc.outbox.messages == before_outbox


def test_bad_outbox_draft_aborts_whole_event(proc, keys, monkeypatch):
    real = event_handlers.HANDLERS[HARD]

    def bad_draft(s, drafts, p, ts, eid):
        out = real(s, drafts, p, ts, eid)
        drafts.append(Draft("not_a_topic", {}, "k"))
        return out

    monkeypatch.setitem(event_handlers.HANDLERS, HARD, bad_draft)
    with pytest.raises(ValueError, match="unknown outbox topic"):
        proc.process(event(keys, HARD, "mail_provider", {"contact_hmac": contact("z")}, event_id="z1"))
    assert proc.state.suppressed == {} and proc.state.suppression_version == 0 and proc.outbox.messages == {}
    assert "z1" not in proc.state.seen_events


def test_short_keys_refused_and_repr_hides_keys(keys):
    with pytest.raises(ValueError):
        EventProcessor({"mail_provider": b"short"})
    proc = EventProcessor(keys)
    assert keys["mail_provider"].hex() not in repr(proc) and "[REDACTED]" in repr(proc)
