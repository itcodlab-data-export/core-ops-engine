"""CORE-005 (Python side): reference EAC semantics == contracts/eac_contract.json.
The same JSON is replayed against the Durable Object in apps/eac-worker."""
import json
import pathlib

import pytest

from core_os.eac import EACState, HttpEACClient, InMemoryEAC, apply_sync, decide, verdict_of
from core_os.errors import EACUnavailable

CONTRACT = json.loads((pathlib.Path(__file__).resolve().parent.parent / "contracts" / "eac_contract.json").read_text())


def _state(d):
    return EACState(kill_switch=d.get("kill_switch", False), watermark_ms=d.get("watermark_ms"),
                    suppression_version=d.get("suppression_version", 0), suppressed=set(d.get("suppressed", [])),
                    locks={k: dict(v) for k, v in d.get("locks", {}).items()})


@pytest.mark.parametrize("case", CONTRACT["revalidate"], ids=lambda c: c["name"])
def test_revalidate_contract(case):
    assert decide(_state(case["state"]), case["request"], case["now_ms"], case["max_lag_ms"]) == case["expect"]


@pytest.mark.parametrize("case", CONTRACT["sync"], ids=lambda c: c["name"])
def test_sync_contract(case):
    s = _state(case["start"])
    for push in case["pushes"]:
        apply_sync(s, push)
    e = case["expect"]
    assert (s.suppression_version, s.watermark_ms, sorted(s.suppressed), s.kill_switch, s.locks) == (
        e["suppression_version"], e["watermark_ms"], sorted(e["suppressed"]), e["kill_switch"], e["locks"])


def test_sync_rejects_bad_payload():
    with pytest.raises(ValueError):
        apply_sync(EACState(), {"watermark_ms": "x", "suppression_version": 1})


@pytest.mark.parametrize("answer", [None, "ALLOW", {}, {"verdict": "allow"}, {"verdict": "MAYBE"}, []])
def test_malformed_answers_are_hold(answer):
    assert verdict_of(answer)[0] == "HOLD"


@pytest.mark.parametrize("fault", ["unreachable", "error500"])
def test_in_memory_faults_raise(fault):
    e = InMemoryEAC()
    e.fault = fault
    with pytest.raises(EACUnavailable):
        e.revalidate({})


def test_http_client_unreachable_raises_and_hides_tokens():
    c = HttpEACClient("http://127.0.0.1:9", "sync-token-xyz", "reval-token-xyz", timeout_s=0.5, allow_loopback=True)
    assert "token-xyz" not in repr(c)
    with pytest.raises(EACUnavailable):
        c.revalidate({"job_id": "j"})
    with pytest.raises(EACUnavailable):
        c.sync({"watermark_ms": 1, "suppression_version": 0})


def test_http_client_against_local_server():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            ok = self.headers.get("authorization") == "Bearer good"
            code = 200 if ok else 401
            out = {"ok": True} if self.path == "/sync" else {"verdict": "ALLOW", "reason": "OK", "echo": body["job_id"]}
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(out if ok else {"error": "unauthorized"}).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}"
        good = HttpEACClient(url, "good", "good", allow_loopback=True)
        good.sync({"watermark_ms": 1, "suppression_version": 0})
        assert verdict_of(good.revalidate({"job_id": "j1"})) == ("ALLOW", "OK")
        with pytest.raises(EACUnavailable):
            HttpEACClient(url, "bad", "bad", allow_loopback=True).revalidate({"job_id": "j1"})
    finally:
        srv.shutdown()


def test_loopback_needs_an_explicit_local_test_opt_in(monkeypatch):
    monkeypatch.delenv("EAC_ALLOW_LOOPBACK_TEST", raising=False)
    for opt in (None, False, "yes", 1):
        with pytest.raises(EACUnavailable):
            HttpEACClient("http://127.0.0.1:9", "sync-token-xyz", "reval-token-xyz", allow_loopback=opt)
    monkeypatch.setenv("EAC_ALLOW_LOOPBACK_TEST", "1")
    HttpEACClient("http://127.0.0.1:9", "sync-token-xyz", "reval-token-xyz")
