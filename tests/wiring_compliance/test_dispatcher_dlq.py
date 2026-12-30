from __future__ import annotations

from dataclasses import asdict, fields

import pytest

from core_os.webhooks.dispatcher_dlq import (DeadLetter, InMemoryDLQ, PayloadRejected, RetryPolicy,
                                             WebhookDispatcher, build_envelope, canonical, idempotency_key)
from core_os.webhooks.hmac_signer import InMemoryNonceStore, verify

from .conftest import ScriptedTransport

SECRET = bytes([9]) * 32
NOW = 1_800_000_000
URL = "https://receiver.example.test/hooks/core"
PAYLOAD = {"event_id": "evt_1", "contact_hmac": "ch_" + "a" * 32, "at_ms": 1_800_000_000_123}


def _env(payload=PAYLOAD, topic="lead.synced", nonce="nonce_0123456789abcdef"):
    return build_envelope(topic, payload, secret=SECRET, now_s=NOW, nonce=nonce)


def _dispatch(*outcomes, policy=None):
    t, dlq, sleeps = ScriptedTransport(*outcomes), InMemoryDLQ(), []
    d = WebhookDispatcher(t, dlq, policy=policy, sleep=sleeps.append)
    return d, t, dlq, sleeps


def test_canonical_and_idempotency_are_deterministic():
    a = canonical({"b": 1, "a": [1, 2]})
    assert a == canonical({"a": [1, 2], "b": 1}) == b'{"a":[1,2],"b":1}'
    assert _env().idempotency_key == _env(dict(reversed(list(PAYLOAD.items())))).idempotency_key
    assert _env().idempotency_key == _env(nonce="nonce_ffffffffffffffff").idempotency_key
    assert _env().idempotency_key != _env({**PAYLOAD, "event_id": "evt_2"}).idempotency_key
    assert _env().idempotency_key != _env(topic="lead.erased").idempotency_key
    assert idempotency_key("t.x", b"{}").startswith("idk_")


def test_envelope_is_signed_and_verifiable():
    env = _env()
    assert env.headers["idempotency-key"] == env.idempotency_key and env.headers["x-core-topic"] == "lead.synced"
    verify(SECRET, env.body, env.headers, now_s=NOW, nonces=InMemoryNonceStore())


@pytest.mark.parametrize("payload", [
    {"to": "someone@example.test"}, {"nested": {"who": "A.B@Example.Test"}}, {"phone": "+91 98765 43210"},
    {"phone": "+14155550123"}, {"x": float("nan")}, {"x": {1, 2}}, {"x": object()},
])
def test_pii_or_non_json_payload_rejected(payload):
    with pytest.raises(PayloadRejected):
        _env(payload)


@pytest.mark.parametrize("topic", ["", "Lead", "a", "lead synced", "x" * 70, "1lead"])
def test_bad_topic_rejected(topic):
    with pytest.raises(PayloadRejected):
        _env(topic=topic)


def test_success_first_try():
    d, t, dlq, sleeps = _dispatch(200)
    r = d.deliver(_env(), URL)
    assert (r.status, r.attempts, r.last_status) == ("DELIVERED", 1, "200")
    assert sleeps == [] and dlq.records == [] and t.calls[0][1] == URL


def test_retries_only_gateway_errors_and_timeouts_with_backoff():
    d, t, dlq, sleeps = _dispatch(502, 503, TimeoutError, 504, 202)
    r = d.deliver(_env(), URL)
    assert (r.status, r.attempts) == ("DELIVERED", 5)
    assert sleeps == [2.0, 4.0, 8.0, 16.0] and dlq.records == []
    assert len({c[3] for c in t.calls}) == 1  # same signed body every attempt


@pytest.mark.parametrize("code", [400, 401, 403])
def test_no_retry_on_client_auth_errors(code):
    d, t, dlq, sleeps = _dispatch(code, 200)
    r = d.deliver(_env(), URL)
    assert (r.status, r.attempts, r.last_status) == ("DEAD_LETTERED", 1, str(code))
    assert len(t.calls) == 1 and sleeps == []
    assert dlq.records == [DeadLetter(_env().idempotency_key, "lead.synced", 1, str(code), "NON_RETRYABLE")]


@pytest.mark.parametrize("code", [301, 404, 409, 422, 429, 500])
def test_other_statuses_dead_letter_without_retry(code):
    d, t, dlq, _ = _dispatch(code)
    assert d.deliver(_env(), URL).status == "DEAD_LETTERED"
    assert len(t.calls) == 1 and dlq.records[0].reason == "UNEXPECTED_STATUS"


def test_network_error_dead_letters_without_retry():
    d, t, dlq, _ = _dispatch(ConnectionRefusedError("refused at receiver.example.test"))
    assert d.deliver(_env(), URL).last_status == "NETWORK"
    assert len(t.calls) == 1 and dlq.records[0].reason == "NETWORK_ERROR"


def test_retry_exhaustion_is_bounded():
    d, t, dlq, sleeps = _dispatch(*([503] * 10))
    r = d.deliver(_env(), URL)
    assert (r.status, r.attempts) == ("DEAD_LETTERED", 5) and len(t.calls) == 5
    assert sleeps == [2.0, 4.0, 8.0, 16.0]
    assert dlq.records[0].reason == "RETRY_EXHAUSTED" and dlq.records[0].last_status == "503"


def test_timeout_exhaustion_and_backoff_cap():
    policy = RetryPolicy(max_attempts=4, base_delay_s=100, max_delay_s=150)
    d, _, dlq, sleeps = _dispatch(TimeoutError, TimeoutError, TimeoutError, TimeoutError, policy=policy)
    assert d.deliver(_env(), URL).last_status == "TIMEOUT"
    assert sleeps == [100, 150, 150] and dlq.records[0].reason == "RETRY_EXHAUSTED"


def test_dead_letter_holds_zero_pii_and_no_transport_data():
    d, _, dlq, _ = _dispatch(403)
    d.deliver(_env(), URL)
    rec = asdict(dlq.records[0])
    assert {f.name for f in fields(DeadLetter)} == set(rec)
    blob = " ".join(str(v) for v in rec.values())
    for leak in ("example.test", "contact_hmac", "evt_1", "x-core-signature", "v1="):
        assert leak not in blob


def test_duplicate_delivery_is_skipped():
    d, t, _, _ = _dispatch(200, 200)
    d.deliver(_env(), URL)
    r = d.deliver(_env(nonce="nonce_ffffffffffffffff"), URL)
    assert r.status == "DUPLICATE" and len(t.calls) == 1


def test_dispatcher_has_no_send_attribute():
    assert not hasattr(WebhookDispatcher, "send")
