from __future__ import annotations

import io
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from core_os.db import Database
from core_os.webhooks.dispatcher_dlq import InMemoryDLQ
from core_os.webhooks.hmac_signer import InMemoryNonceStore
from core_os.wiring import preflight_check as pf
from core_os.wiring.config_loader import load_settings
from core_os.wiring.network_bindings import (BindingError, HttpAlertSink, NeonPoolPolicy, claim_all_then_close,
                                             should_poll)
from core_os.wiring.runtime_factory import UnboundTransport, build_runtime

from .conftest import ScriptedTransport, good_env

ROOT = Path(__file__).resolve().parents[2]


class FakeConn:
    def execute(self, sql):
        assert sql == "SELECT 1 AS ok"
        return self

    def fetchone(self):
        return {"ok": 1}


class FakeDB:
    def __init__(self, dsn, connect_timeout):
        self.dsn, self.connect_timeout, self.events = dsn, connect_timeout, []

    @contextmanager
    def session(self):
        self.events.append("open")
        try:
            yield FakeConn()
        finally:
            self.events.append("close")


class FakeEAC:
    answer = {"verdict": "DENY", "reason": "BAD_REQUEST"}

    def __init__(self, url, sync_token, revalidate_token):
        self.url = url

    def revalidate(self, req):
        assert req == {}
        return dict(self.answer)


def _rt(env, transport=None, **kw):
    return build_runtime(load_settings(env), transport=transport or ScriptedTransport(), dlq=InMemoryDLQ(),
                         nonces=InMemoryNonceStore(), sleep=lambda s: None, **kw)


def test_runtime_wires_components_from_settings_only(env):
    rt = _rt(env, database_factory=FakeDB, eac_factory=FakeEAC)
    assert rt.db.dsn == env["NEON_DSN"] and rt.db.connect_timeout == 10 and rt.db.events == []
    assert rt.eac.url == env["EAC_WORKER_URL"]
    assert rt.adapter_url("mail") == "https://mail.example.test/hook"
    assert rt.webhook_secret == bytes([4]) * 32
    assert rt.keyring.current_version == 2
    with pytest.raises(BindingError):
        rt.adapter_url("unknown")


def test_real_runtime_opens_nothing_and_redacts(env):
    rt = _rt(env)
    assert isinstance(rt.db, Database)
    text = " ".join(repr(x) for x in (rt, rt.db, rt.eac, rt.keyring, rt.backup, rt.alerts, rt.erasure))
    secrets = [v for k, v in good_env().items() if k not in ("EAC_WORKER_URL", "ADAPTER_ENDPOINTS")]
    assert secrets and not any(v in text for v in secrets)


@pytest.mark.parametrize("missing", ["transport", "dlq", "nonces"])
def test_factory_refuses_missing_bindings(env, missing):
    kw = {"transport": ScriptedTransport(), "dlq": InMemoryDLQ(), "nonces": InMemoryNonceStore(), missing: None}
    with pytest.raises(BindingError):
        build_runtime(load_settings(env), **kw)


@pytest.mark.parametrize("policy", [NeonPoolPolicy(min_size=1), NeonPoolPolicy(max_size=0),
                                    NeonPoolPolicy(max_size=11), NeonPoolPolicy(max_idle_s=300),
                                    NeonPoolPolicy(max_idle_s=0), NeonPoolPolicy(idle_poll=True),
                                    NeonPoolPolicy(connect_timeout_s=0)])
def test_unsafe_pool_policy_fails_closed(env, policy):
    with pytest.raises(BindingError):
        policy.validate()
    with pytest.raises(BindingError):
        _rt(env, pool_policy=policy)


def test_default_pool_policy_is_idle_zero():
    p = NeonPoolPolicy().validate()
    assert p.min_size == 0 and p.max_idle_s < 300 and p.idle_poll is False


def test_claim_all_then_close_runs_work_after_session_closed():
    db = FakeDB("dsn", 1)
    seen = []
    n = claim_all_then_close(db, lambda conn: [1, 2, 3], lambda item: seen.append((item, list(db.events))))
    assert n == 3
    assert all(events == ["open", "close"] for _, events in seen)


@pytest.mark.parametrize("hint,expected", [(None, False), (0, False), (-1, False), (1, True), (50, True)])
def test_idle_zero_poll(hint, expected):
    assert should_poll(hint) is expected


def test_alert_sink_posts_and_fails_closed():
    t = ScriptedTransport(200, 500)
    sink = HttpAlertSink(t, "https://alerts.example.test/core-os")
    sink.post("core-os", "queue held")
    assert t.calls[0][:2] == ("POST", "https://alerts.example.test/core-os") and t.calls[0][3] == b"queue held"
    with pytest.raises(BindingError):
        sink.post("core-os\r\nx-injected: 1", "again")
    assert t.calls[1][2] == {"title": "core-os x-injected: 1"}
    assert "example.test" not in repr(sink)


def test_unbound_transport_refuses():
    with pytest.raises(BindingError):
        UnboundTransport().perform("GET", "https://x.example.test", {}, b"", 1)


def _main(env, **kw):
    out = io.StringIO()
    code = pf.main([], env=env, out=out, database_factory=FakeDB, eac_factory=FakeEAC, **kw)
    return code, out.getvalue()


def test_preflight_passes_with_default_probes(env):
    code, text = _main(env)
    assert code == 0 and text.strip().endswith("PREFLIGHT: PASS")
    assert "PASS probe:neon_select_1" in text and "PASS probe:eac_bad_request" in text
    for value in good_env().values():
        assert value not in text


@pytest.mark.parametrize("mutate,failed", [
    (lambda e: e.pop("NEON_DSN"), "env_complete"),
    (lambda e: e.update(BACKUP_MASTER_KEY=e["ROOT_MASTER_KEY_V1"]), "key_separation"),
    (lambda e: e.update(CORE_OS_MONTHLY_BUDGET_INR="500"), "zero_cost_ceiling"),
])
def test_preflight_fails_closed(env, mutate, failed):
    mutate(env)
    code, text = _main(env)
    assert code == 1 and f"FAIL {failed}" in text and text.strip().endswith("PREFLIGHT: FAIL")
    assert env.get("ROOT_MASTER_KEY_V1", "x") not in text


def test_preflight_unhealthy_or_crashing_probe(env, monkeypatch):
    monkeypatch.setattr(FakeEAC, "answer", {"verdict": "ALLOW", "reason": "OK"})
    code, text = _main(env)
    assert code == 1 and "FAIL probe:eac_bad_request: unhealthy" in text

    def boom(rt):
        raise RuntimeError(f"leak {env['EAC_SYNC_TOKEN']}")

    code, text = _main(env, probes={"egress": boom})
    assert code == 1 and "FAIL probe:egress: RuntimeError" in text and env["EAC_SYNC_TOKEN"] not in text


def test_preflight_requires_at_least_one_probe(env):
    code, text = _main(env, probes={})
    assert code == 1 and "FAIL probes" in text
    code, _ = _main(env, probes={"ok": lambda rt: True})
    assert code == 0
    code, _ = _main(env, probes={"truthy_not_true": lambda rt: 1})
    assert code == 1


def test_preflight_bad_pool_policy(env):
    code, text = _main(env, pool_policy=NeonPoolPolicy(min_size=2))
    assert code == 1 and "FAIL runtime_build: BindingError" in text


def test_preflight_module_is_runnable_and_fails_closed_on_empty_env():
    clean = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT)}
    proc = subprocess.run([sys.executable, "-m", "core_os.wiring.preflight_check"], cwd=ROOT, env=clean,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1
    assert "FAIL env_complete: config NEON_DSN" in proc.stdout and "PREFLIGHT: FAIL" in proc.stdout
