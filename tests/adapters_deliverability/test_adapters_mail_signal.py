"""CORE-021: mail engine (M*) and lead intake (ISE*) adapters, fully mocked."""
from datetime import datetime, timezone

import pytest

from core_os import inbound
from core_os.adapters.base import AdapterConfigError, EndpointConfig
from core_os.adapters.mail_adapter import MailEngineAdapter, SafetyFlagsFailed, failed_safety_flags
from core_os.adapters.signal_adapter import LeadRejected, SignalIntakeAdapter, normalize
from core_os.errors import ProviderChallenge, ProviderContractChanged

from .fakes import ENV, KEY, SIGN_KEY, FakeTransport, cfg, job, resp

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def test_endpoint_config_env_only_https_and_redacted():
    c = EndpointConfig.from_env("MAIL_ENGINE", ENV)
    assert c.base_url == ENV["MAIL_ENGINE_BASE_URL"] and "test-mail-token" not in repr(c)
    with pytest.raises(AdapterConfigError):
        EndpointConfig.from_env("MAIL_ENGINE", {})
    with pytest.raises(AdapterConfigError):
        EndpointConfig.from_env("X", {"X_BASE_URL": "http://plain.example.test", "X_TOKEN": "t"})


def test_mail_send_carries_ids_only_and_returns_message_id():
    t = FakeTransport(resp(202, message_id="m-1", idempotency_key="ik_1"))
    a = MailEngineAdapter.from_env(t, ENV)
    assert a.send(job(), "ik_1") == "m-1"
    method, url, headers, body = t.calls[0]
    assert method == "POST" and url == "https://mail-engine.example.test/v1/messages"
    assert headers["Authorization"] == "Bearer test-mail-token"
    assert body["idempotency_key"] == "ik_1" and body["contact_hmac"] == "c" * 64
    assert set(body["safety_flags"]) == {f"L{n}" for n in range(1, 10)}
    assert "email" not in body and "test-mail-token" not in repr(a)


@pytest.mark.parametrize("flags", [None, {}, {f"L{n}": True for n in range(1, 9)},
                                   {**{f"L{n}": True for n in range(1, 10)}, "L5": False},
                                   {**{f"L{n}": True for n in range(1, 10)}, "L9": "true"}])
def test_mail_l1_l9_fail_closed_before_any_transport_call(flags):
    t = FakeTransport()
    a = MailEngineAdapter(t, cfg("MAIL_ENGINE"))
    j = job(payload={"template_ref": "tpl-1", "safety_flags": flags})
    assert failed_safety_flags(flags) and a.preflight(j)
    with pytest.raises(SafetyFlagsFailed):
        a.send(j, "ik_1")
    assert t.calls == []


def test_mail_rejects_non_mail_channel():
    assert MailEngineAdapter(FakeTransport(), cfg("MAIL_ENGINE")).preflight(job(channel="social")) == \
        ["CHANNEL_NOT_MAIL"]


@pytest.mark.parametrize("r,exc", [(resp(429), ProviderChallenge), (resp(200, status="CHALLENGE"), ProviderChallenge),
                                   (resp(500), ProviderContractChanged), (resp(202), ProviderContractChanged),
                                   (resp(202, message_id="m", idempotency_key="ik_other"), ProviderContractChanged)])
def test_mail_engine_errors_map_to_upe_outcomes(r, exc):
    with pytest.raises(exc):
        MailEngineAdapter(FakeTransport(r), cfg("MAIL_ENGINE")).send(job(), "ik_1")


def test_mail_x15_reconciliation_mapping_feeds_inbound_loop():
    a = MailEngineAdapter(FakeTransport(resp(200, x15_status="FOUND_IN_SENT", message_id="m-9"),
                                        resp(200, x15_status="NOT_IN_SENT_FINAL"),
                                        resp(200, x15_status="NOT_IN_SENT_YET"),
                                        resp(200, x15_status="SOMETHING_NEW")), cfg("MAIL_ENGINE"))
    sent = a.reconcile("job-1", "ik_1", now=NOW)
    assert sent["type"] == "provider_sent" and sent["payload"] == {"job_id": "job-1", "provider_msg_id": "m-9"}
    sent["signature"] = inbound.sign(sent, SIGN_KEY)
    proc = inbound.InboundProcessor(None, SIGN_KEY, clock=lambda: NOW)
    assert proc.validate(sent) == NOW  # accepted by the existing return loop (source provider_sent_check)
    assert a.reconcile("job-1", "ik_1", now=NOW)["type"] == "provider_not_sent"
    assert a.reconcile("job-1", "ik_1", now=NOW) is None
    with pytest.raises(ProviderContractChanged):
        a.reconcile("job-1", "ik_1", now=NOW)


RAW = {"stage": "RAW", "email": " Owner@Acme-Widgets.example ", "name": "Some Person", "phone": "+10000000000",
       "source_name": "public directory", "collected_at": "2026-12-01T10:00:00+00:00", "jurisdiction": "usa"}


def test_signal_normalize_raw_is_ineligible_and_pii_free():
    rec = normalize(RAW, KEY)
    assert rec.eligibility_status == "INELIGIBLE" and rec.jurisdiction == "US"
    assert rec.contact_hmac == normalize({**RAW, "email": "owner@acme-widgets.example"}, KEY).contact_hmac
    flat = repr(rec).lower()
    assert "owner" not in flat and "acme" not in flat and "person" not in flat and "+1000" not in flat


@pytest.mark.parametrize("bad", [{**RAW, "stage": "SCORED"}, {**RAW, "eligibility_status": "ELIGIBLE"},
                                 {**RAW, "eligible": True}, {**RAW, "email": "nope"},
                                 {k: v for k, v in RAW.items() if k != "source_name"},
                                 {**RAW, "collected_at": "yesterday"}])
def test_signal_refuses_anything_but_complete_raw(bad):
    with pytest.raises(LeadRejected):
        normalize(bad, KEY)


def test_signal_pull_writes_only_accepted_records_to_sink():
    rows = []
    t = FakeTransport(resp(200, items=[RAW, {**RAW, "stage": "ENRICHED"}], next_cursor="c2"))
    a = SignalIntakeAdapter.from_env(t, KEY, rows.append, ENV)
    report = a.pull("c1")
    assert report.accepted == 1 and report.next_cursor == "c2" and sum(report.rejected.values()) == 1
    assert t.calls[0][0] == "GET" and t.calls[0][1].endswith("/v1/leads?stage=RAW&cursor=c1")
    assert [r.eligibility_status for r in rows] == ["INELIGIBLE"]
    with pytest.raises(ProviderContractChanged):
        SignalIntakeAdapter(FakeTransport(resp(200, items="x")), cfg("SIGNAL"), KEY, rows.append).pull()
