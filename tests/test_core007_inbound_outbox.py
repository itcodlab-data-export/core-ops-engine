"""CORE-007: closed inbound return loop + transactional outbox -> EAC /sync."""
import threading
from datetime import datetime, timedelta, timezone

import pytest

from core_os import mbc, outbox, upe
from core_os.errors import InboundRejected
from core_os.inbound import InboundProcessor, sign

from .helpers import BRANCH_POLICY, TODAY, RecordingProvider, make_job

KEY = b"k" * 32


def ev(event_id, etype, source, payload, ts=None, key=KEY):
    e = {"event_id": event_id, "type": etype, "source": source, "payload": payload,
         "event_ts": (ts or datetime.now(timezone.utc)).isoformat()}
    e["signature"] = sign(e, key)
    return e


def counter(db):
    with db.session() as conn:
        return conn.execute("SELECT version FROM suppression_version_counter").fetchone()["version"]


def outbox_rows(db):
    with db.session() as conn:
        return conn.execute("SELECT event_id, topic, status, retry_count, dlq_reason FROM transactional_outbox "
                            "ORDER BY outbox_id").fetchall()


def test_opt_out_is_atomic_with_outbox_and_pushed(db, eac):
    proc = InboundProcessor(db, KEY, eac=eac)
    r = proc.process(ev("e1", "opt_out", "mail_provider", {"contact_hmac": "h1"}))
    assert (r.status, r.action) == ("PROCESSED", "suppressed")
    assert counter(db) == 1
    rows = outbox_rows(db)
    assert [(x["topic"], x["status"]) for x in rows] == [("eac.suppress", "PROCESSED")]
    assert "h1" in eac.state.suppressed and eac.state.suppression_version == 1


def test_duplicate_event_is_ignored(db, eac):
    proc = InboundProcessor(db, KEY, eac=eac)
    e = ev("e1", "opt_out", "mail_provider", {"contact_hmac": "h1"})
    assert proc.process(e).status == "PROCESSED"
    assert proc.process(e).status == "DUPLICATE"
    assert counter(db) == 1 and len(outbox_rows(db)) == 1


def test_concurrent_duplicate_delivery_processed_once(db, eac):
    proc = InboundProcessor(db, KEY, eac=eac)
    e = ev("same", "opt_out", "mail_provider", {"contact_hmac": "h1"})
    results, barrier = [], threading.Barrier(8)

    def go():
        barrier.wait()
        results.append(proc.process(e, flush=False).status)

    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(results).count("PROCESSED") == 1 and counter(db) == 1


def test_second_opt_out_same_contact_no_bump(db, eac):
    proc = InboundProcessor(db, KEY, eac=eac)
    proc.process(ev("e1", "opt_out", "mail_provider", {"contact_hmac": "h1"}))
    r = proc.process(ev("e2", "opt_out", "website_a10", {"contact_hmac": "h1"}))
    assert r.action == "already_suppressed" and counter(db) == 1


@pytest.mark.parametrize("etype,source", [("opt_out", "random_site"), ("bounce", "social_provider"),
                                           ("provider_sent", "mail_provider"), ("nonsense", "operator")])
def test_wrong_source_rejected(db, etype, source):
    with pytest.raises(InboundRejected):
        InboundProcessor(db, KEY).process(ev("e", etype, source, {"contact_hmac": "h", "job_id": "j"}))


def test_bad_signature_and_timestamps_rejected(db):
    proc = InboundProcessor(db, KEY)
    forged = ev("e", "opt_out", "mail_provider", {"contact_hmac": "h"}, key=b"x" * 32)
    with pytest.raises(InboundRejected, match="signature"):
        proc.process(forged)
    for ts in (datetime.now(timezone.utc) + timedelta(minutes=6), datetime.now(timezone.utc) - timedelta(days=8)):
        with pytest.raises(InboundRejected, match="window"):
            proc.process(ev("e", "opt_out", "mail_provider", {"contact_hmac": "h"}, ts=ts))
    naive = ev("e", "opt_out", "mail_provider", {"contact_hmac": "h"})
    naive["event_ts"] = "2026-12-30T10:00:00"
    naive["signature"] = sign(naive, KEY)
    with pytest.raises(InboundRejected, match="timezone"):
        proc.process(naive)
    with pytest.raises(ValueError):
        InboundProcessor(db, b"short")
    assert counter(db) == 0


def test_bounce_reply_and_a10(db, eac):
    proc = InboundProcessor(db, KEY, eac=eac)
    assert proc.process(ev("b1", "bounce", "mail_provider", {"contact_hmac": "h1", "kind": "soft"})).action \
        == "soft_bounce_recorded"
    assert proc.process(ev("b2", "bounce", "mail_provider", {"contact_hmac": "h1", "kind": "hard"})).action \
        == "suppressed"
    assert proc.process(ev("r1", "reply", "social_provider", {"contact_hmac": "h2"})).action == "suppressed"
    assert proc.process(ev("a1", "a10_lead", "website_a10", {"contact_hmac": "h3", "prospect_key": "p3"})).action \
        == "inbound_lead_suppressed"
    with db.session() as conn:
        reasons = {r["contact_hmac"]: r["reason"] for r in conn.execute("SELECT * FROM global_suppression")}
        intake = conn.execute("SELECT source_name, eligibility_status FROM raw_leads_intake WHERE prospect_key='p3'"
                              ).fetchone()
    assert reasons == {"h1": "HARD_BOUNCE", "h2": "REPLIED", "h3": "INBOUND_LEAD"}
    assert intake == {"source_name": "inbound_form/a10", "eligibility_status": "INELIGIBLE"}
    assert eac.state.suppressed == {"h1", "h2", "h3"} and eac.state.suppression_version == 3


def test_eac_down_retries_then_dlq_and_freezes_watermark(db, eac):
    proc = InboundProcessor(db, KEY, eac=eac)
    eac.fault = "unreachable"
    proc.process(ev("e1", "opt_out", "mail_provider", {"contact_hmac": "h1"}))  # push attempt 1 fails
    for _ in range(3):
        rep = outbox.run_once(db, eac, max_retries=5)
        assert rep.failed
    assert outbox_rows(db)[0]["status"] == "PENDING" and outbox_rows(db)[0]["retry_count"] == 4
    rep = outbox.run_once(db, eac, max_retries=5)
    row = outbox_rows(db)[0]
    assert (row["status"], row["dlq_reason"]) == ("DLQ", "EAC_UNREACHABLE")
    eac.fault = None
    rep = outbox.run_once(db, eac)  # heartbeat push works, but watermark cannot pass the DLQ event
    assert not rep.failed and rep.pushed == 0
    with db.session() as conn:
        created = conn.execute("SELECT (extract(epoch FROM created_at)*1000)::bigint AS ms FROM transactional_outbox"
                               ).fetchone()["ms"]
    assert eac.state.watermark_ms < created and eac.state.suppression_version == 0
    assert outbox.requeue_dlq(db, "eac.suppress:h1")
    outbox.run_once(db, eac)
    assert "h1" in eac.state.suppressed and eac.state.suppression_version == 1


def test_poison_event_goes_to_dlq_without_blocking_others(db, eac):
    with db.session() as conn:
        outbox.emit(conn, "eac.lock", {"prospect_key": "p"}, event_id="poison-1")
        outbox.emit(conn, "eac.suppress", {"contact_hmac": "h9", "suppression_version": 0}, event_id="ok-1")
    rep = outbox.run_once(db, eac)
    st = {r["event_id"]: (r["status"], r["dlq_reason"]) for r in outbox_rows(db)}
    assert st["poison-1"][0] == "DLQ" and st["poison-1"][1].startswith("POISON:")
    assert st["ok-1"] == ("PROCESSED", None) and "h9" in eac.state.suppressed and rep.dlq == 1
    with pytest.raises(ValueError):
        with db.session() as conn:
            outbox.emit(conn, "not.a.topic", {})


def test_dispatcher_is_idempotent_when_pushed_twice(db, eac):
    InboundProcessor(db, KEY, eac=None).process(ev("e1", "opt_out", "mail_provider", {"contact_hmac": "h1"}))
    payloads = []
    real = eac.sync
    eac.sync = lambda p: (payloads.append(p), real(p))[1]
    outbox.run_once(db, eac)
    real(payloads[0])  # duplicated delivery of the same push
    assert eac.state.suppressed == {"h1"} and eac.state.suppression_version == 1


def test_kill_switch_via_outbox(db, eac):
    outbox.set_kill_switch(db, True)
    outbox.run_once(db, eac)
    assert eac.state.kill_switch is True
    outbox.set_kill_switch(db, False)
    outbox.run_once(db, eac)
    assert eac.state.kill_switch is False


def _accepted_job(db, eac):
    gate = upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)
    make_job(db, 1)
    [job] = mbc.claim_batch(db, "w", 5, used_cu_hours=0)
    return gate, job, gate.authorize(job)


def test_provider_sent_confirms_accepted(db, eac):
    gate, job, d = _accepted_job(db, eac)
    r = gate.dispatch(job, d.permit, RecordingProvider())
    proc = InboundProcessor(db, KEY, eac=eac)
    out = proc.process(ev("s1", "provider_sent", "provider_sent_check", {"job_id": "job-1",
                                                                         "provider_msg_id": r.provider_msg_id}))
    assert out.action == "confirmed" and mbc.get_job(db, "job-1").state == "CONFIRMED"
    assert proc.process(ev("s2", "provider_sent", "provider_sent_check", {"job_id": "job-1"})).action \
        == "ignored_in_confirmed"
