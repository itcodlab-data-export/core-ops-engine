"""D5-MEGA: X15 Sent-folder and official-API reconciliation, signed verdicts, provider-match rule."""
from dataclasses import replace
from datetime import timedelta

import pytest

from core_os import inbound
from core_os.reconciliation import ABSENT, REQUIRED, SENT, VerdictSigner, provider_check_port
from core_os.reconciliation.api_reconciler import ApiDispatch, ApiReconciler, OutboxItem
from core_os.reconciliation.mail_reconciler import MailDispatch, MailReconciler, SentMessage, planned_message_id

from .fakes import KEY, NOW, Boom, Outbox, SentPort

SIGNER = VerdictSigner(KEY)
D = MailDispatch(job_id="job-1", idempotency_key="ik_abc", account_id="acct-1", sending_domain="outreach.example",
                 recipient_hmac="r" * 64, dispatched_at=NOW - timedelta(minutes=40), in_reply_to=None)
MID = planned_message_id("ik_abc", "outreach.example")


def _sent(**over) -> SentMessage:
    base = dict(message_id=MID, in_reply_to=None, recipient_hmac="r" * 64, sent_at=D.dispatched_at)
    base.update(over)
    return SentMessage(**base)


def test_planned_message_id_is_deterministic_and_config_driven():
    assert MID == planned_message_id("ik_abc", "Outreach.Example") and MID.endswith("@outreach.example>")
    assert MID != planned_message_id("ik_abd", "outreach.example")
    with pytest.raises(ValueError):
        planned_message_id("", "outreach.example")


def test_x15_found_in_sent_confirms_and_never_retries():
    port = SentPort([_sent()])
    v = MailReconciler(port, SIGNER).reconcile(D, NOW)
    assert (v.status, v.provider_check, v.escalate) == (SENT, "SENT", False)
    assert v.allows("CONFIRM") and not v.allows("SAFE_ABORT") and SIGNER.verify(v)
    assert port.calls[0][1] == MID and MID not in repr(v)  # only a hash of the evidence is kept


def test_x15_absent_after_grace_is_safe_abort_and_within_grace_waits():
    v = MailReconciler(SentPort([]), SIGNER).reconcile(D, NOW)
    assert (v.status, v.provider_check) == (ABSENT, "NOT_SENT") and v.allows("SAFE_ABORT")
    early = MailReconciler(SentPort([]), SIGNER).reconcile(replace(D, dispatched_at=NOW - timedelta(minutes=5)), NOW)
    assert (early.status, early.escalate, early.reason) == (REQUIRED, False, "WITHIN_GRACE_WINDOW")


@pytest.mark.parametrize("port", [SentPort(error=TimeoutError()), SentPort(error=Boom()), SentPort(result="junk")])
def test_x15_probe_error_or_timeout_fails_closed_to_hitl(port):
    v = MailReconciler(port, SIGNER).reconcile(D, NOW)
    assert (v.status, v.provider_check, v.escalate) == (REQUIRED, "UNKNOWN", True)
    assert not v.allows("CONFIRM") and not v.allows("SAFE_ABORT")


@pytest.mark.parametrize("bad", [_sent(recipient_hmac="x" * 64), _sent(in_reply_to="<other@outreach.example>"),
                                 _sent(sent_at=NOW + timedelta(hours=2))])
def test_x15_id_match_that_disagrees_is_never_confirmed(bad):
    v = MailReconciler(SentPort([bad]), SIGNER).reconcile(D, NOW)
    assert (v.status, v.reason, v.escalate) == (REQUIRED, "SENT_MATCH_DISAGREES", True)


def test_x15_in_reply_to_cross_check_and_duplicates():
    reply = replace(D, in_reply_to="<thread-1@outreach.example>")
    ok = MailReconciler(SentPort([_sent(in_reply_to="<thread-1@outreach.example>")]), SIGNER).reconcile(reply, NOW)
    assert ok.status == SENT
    dup = MailReconciler(SentPort([_sent(), _sent()]), SIGNER).reconcile(D, NOW)
    assert (dup.status, dup.reason) == (REQUIRED, "DUPLICATE_IN_SENT")


A = ApiDispatch(job_id="job-2", idempotency_key="ik_api", provider="linkedin_official_api", channel="social",
                dispatched_at=NOW - timedelta(hours=1))


@pytest.mark.parametrize("items,status,check,escalate", [
    ([OutboxItem("ik_api", "obj-1", "published")], SENT, "SENT", False),
    ([OutboxItem("ik_api", "obj-1", "failed")], ABSENT, "NOT_SENT", False),
    ([], ABSENT, "NOT_SENT", False),
    ([OutboxItem("ik_api", "obj-1", "pending")], REQUIRED, "UNKNOWN", False),
    ([OutboxItem("ik_api", "o1", "published"), OutboxItem("ik_api", "o2", "published")], REQUIRED, "UNKNOWN", True),
    ([OutboxItem("ik_api", "o1", "failed"), OutboxItem("ik_api", "o2", "published")], REQUIRED, "UNKNOWN", True),
    ([OutboxItem("ik_other", "o1", "published")], REQUIRED, "UNKNOWN", True),
    ([OutboxItem("ik_api", "o1", "shadow_state")], REQUIRED, "UNKNOWN", True)])
def test_official_api_outbox_reconciliation(items, status, check, escalate):
    port = Outbox(items)
    v = ApiReconciler(port, SIGNER).reconcile(A, NOW)
    assert (v.status, v.provider_check, v.escalate) == (status, check, escalate)
    assert port.calls == [("linkedin_official_api", "ik_api")]


def test_official_api_guards():
    assert ApiReconciler(Outbox([]), SIGNER).reconcile(replace(A, dispatched_at=NOW), NOW).status == REQUIRED
    assert ApiReconciler(Outbox(error=Boom()), SIGNER).reconcile(A, NOW).escalate
    with pytest.raises(ValueError):
        ApiReconciler(Outbox([]), SIGNER).reconcile(replace(A, provider="scraped_web_ui"), NOW)
    for p in ("meta_official_api", "x_official_api"):
        assert ApiReconciler(Outbox([OutboxItem("ik_api", "o", "sent")]), SIGNER).reconcile(
            replace(A, provider=p), NOW).status == SENT


def test_provider_check_port_matches_control_plane_rule():
    sent = MailReconciler(SentPort([_sent()]), SIGNER).reconcile(D, NOW)
    absent = MailReconciler(SentPort([]), SIGNER).reconcile(D, NOW)
    unknown = MailReconciler(SentPort(error=Boom()), SIGNER).reconcile(D, NOW)
    tampered = replace(absent, job_id="job-9")
    assert provider_check_port([sent], SIGNER)("job-1", "ik_abc") == "SENT"
    assert provider_check_port([absent], SIGNER)("job-1", "ik_abc") == "NOT_SENT"
    assert provider_check_port([absent, unknown], SIGNER)("job-1", "ik_abc") == "UNKNOWN"
    assert provider_check_port([absent, sent], SIGNER)("job-1", "ik_abc") == "SENT"  # sent is never aborted
    assert provider_check_port([tampered], SIGNER)("job-9", "ik_abc") == "UNKNOWN"
    assert provider_check_port([sent], VerdictSigner(b"z" * 32))("job-1", "ik_abc") == "UNKNOWN"


def test_verdict_feeds_inbound_return_loop():
    key = b"s" * 32
    for verdict, etype in ((MailReconciler(SentPort([_sent()]), SIGNER).reconcile(D, NOW), "provider_sent"),
                           (MailReconciler(SentPort([]), SIGNER).reconcile(D, NOW), "provider_not_sent")):
        event = verdict.to_inbound_event()
        assert event["type"] == etype
        event["signature"] = inbound.sign(event, key)
        assert inbound.InboundProcessor(None, key, clock=lambda: NOW).validate(event) == NOW
    assert MailReconciler(SentPort(error=Boom()), SIGNER).reconcile(D, NOW).to_inbound_event() is None
    with pytest.raises(ValueError):
        VerdictSigner(b"short")
