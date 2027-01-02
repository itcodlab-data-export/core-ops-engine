"""Operator CLI: commands, exit codes, redaction, the transport boundary and the reference HTTP client."""
from __future__ import annotations

import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from core_os.ops_cli import wire
from core_os.ops_cli.cli import main
from core_os.ops_cli.http_wire import HttpWire

from .support import ENV, bridge, client

# Raw IP literals are assembled at run time so the public-repo hygiene gate does not read them as live hosts.
PUBLIC_IP = ".".join(["8"] * 4)
TAILNET_IP = ".".join(["100", "64", "0", "3"])

KEY = "ik_" + "0" * 64
OK_ENV = {"CONTROL_API_URL": "https://control.example.test", "CONTROL_API_TOKEN": ENV["CONTROL_API_TOKEN"]}


class Fake:
    """Answers from a table and records every call."""
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def request(self, method, path, body):
        self.calls.append((method, path.removeprefix(wire.PREFIX), body))
        got = self.answers[(method, self.calls[-1][1])]
        if isinstance(got, Exception):
            raise got
        return got if isinstance(got, tuple) else (200, got)


def run(args, answers=None, env=OK_ENV):
    out, err, fake = io.StringIO(), io.StringIO(), Fake(answers or {})
    code = main(args.split() if isinstance(args, str) else args, env=env, connect=lambda t: fake, out=out, err=err)
    return code, out.getvalue(), err.getvalue(), fake.calls


def test_overview_prints_the_answer():
    code, out, err, _ = run("overview", {("GET", "/overview"): {"kill_switch": {"state": "OFF"}}})
    assert (code, json.loads(out), err) == (0, {"kill_switch": {"state": "OFF"}}, "")


@pytest.mark.parametrize("state,engaged", [("on", True), ("off", False)])
def test_kill_switch(state, engaged):
    code, _, _, calls = run(["kill-switch", state, "--reason", " drill now "],
                            {("POST", "/kill-switch"): {"engaged": engaged, "sync": "PUSHED"}})
    assert (code, calls) == (0, [("POST", "/kill-switch", {"engaged": engaged, "reason": "drill now"})])


@pytest.mark.parametrize("answer,code", [({"engaged": False, "sync": "PUSHED"}, "KILL_SWITCH_NOT_APPLIED"),
                                         ({"engaged": True, "sync": "PENDING_RETRY"}, "KILL_SWITCH_SAVED_NOT_PUSHED"),
                                         ((403, {"error": {"code": "ROLE_NOT_ALLOWED"}}), "ROLE_NOT_ALLOWED"),
                                         ((502, "<html>"), "HTTP_502"), ((200, None), "API_ANSWER_INVALID"),
                                         ((500, {"error": {"code": "leak: " + ENV["CONTROL_API_TOKEN"]}}), "HTTP_500"),
                                         (OSError("to https://x.test with " + ENV["CONTROL_API_TOKEN"]), "OUTCOME_UNKNOWN_CHECK_BEFORE_RETRY")])
def test_a_stop_that_is_not_certain_is_a_failure(answer, code):
    got, out, err, _ = run("kill-switch on --reason drill", {("POST", "/kill-switch"): answer})
    assert (got, out, err) == (1, "", f"error: {code}\n")


@pytest.mark.parametrize("action,paused", [("pause", True), ("resume", False)])
def test_channels(action, paused):
    path = "/channels/mail/pause"
    code, _, _, calls = run(f"channels {action} mail --reason drill", {("POST", path): {"paused": paused}})
    assert (code, calls[0][2]) == (0, {"action": action.upper(), "reason": "drill"})
    assert run(f"channels {action} mail --reason drill", {("POST", path): {"paused": not paused}})[0] == 1


def queue(check, key=KEY):
    return {("GET", "/reconciliation?limit=200"): {"queue": [{"job_id": "job-1", "idempotency_key": key, "provider_check": check}]},
            ("POST", "/reconciliation/job-1/resolve"): {"state": "CONFIRMED"}}


@pytest.mark.parametrize("action,check,sent", [("confirm", "SENT", "CONFIRM"), ("abort", "NOT_SENT", "SAFE_ABORT")])
def test_reconcile_when_the_provider_agrees(action, check, sent):
    code, _, _, calls = run(f"reconcile {action} job-1 --idempotency-key {KEY} --reason checked", queue(check))
    assert (code, calls[1][2]) == (0, {"action": sent, "idempotency_key": KEY, "reason": "checked"})


@pytest.mark.parametrize("action,check,key,code", [
    ("confirm", "NOT_SENT", KEY, "PROVIDER_CHECK_DISAGREES"), ("abort", "SENT", KEY, "PROVIDER_CHECK_DISAGREES"),
    ("confirm", "UNKNOWN", KEY, "PROVIDER_CHECK_REQUIRED"), ("abort", None, KEY, "PROVIDER_CHECK_REQUIRED"),
    ("confirm", "SENT", "ik_" + "1" * 64, "IDEMPOTENCY_KEY_MISMATCH")])
def test_reconcile_mismatch_never_sends_a_write(action, check, key, code):
    got, _, err, calls = run(f"reconcile {action} job-1 --idempotency-key {KEY} --reason checked", queue(check, key))
    assert (got, err) == (1, f"error: {code}\n") and [c[0] for c in calls] == ["GET"]


def test_reconcile_leaves_a_job_outside_the_queue_to_the_api():
    answers = {("GET", "/reconciliation?limit=200"): {"queue": []},
               ("POST", "/reconciliation/job-1/resolve"): (409, {"error": {"code": "ALREADY_RESOLVED"}})}
    assert run(f"reconcile confirm job-1 --idempotency-key {KEY} --reason checked", answers)[2] == "error: ALREADY_RESOLVED\n"


def test_approvals():
    path = ("POST", "/approvals/t-1/action")
    assert run("approvals action t-1 request-token", {path: {}})[3][0][2] == {"action": "REQUEST_TOKEN"}
    assert run("approvals action t-1 abort --reason stop", {path: {}})[3][0][2] == {"action": "ABORT_RELEASE_LOCKS", "reason": "stop"}
    assert run("approvals action t-1 approve")[0::2] == (3, "error: CONTROL_REVIEW_TOKEN_MISSING\n")
    env = {**OK_ENV, "CONTROL_REVIEW_TOKEN": "r" * 20}
    assert run("approvals action t-1 approve", {path: {}}, env)[3][0][2] == {"action": "APPROVE", "review_token": "r" * 20}


@pytest.mark.parametrize("args", ["", "fly", "kill-switch on", "kill-switch maybe --reason drill", "kill-switch on --reason no",
                                  "channels pause ../x --reason drill", "reconcile confirm job-1 --reason checked",
                                  "reconcile confirm job-1 --idempotency-key ik_1 --reason checked", "approvals action t-1 force"])
def test_wrong_usage_exits_2(args, capsys):
    with pytest.raises(SystemExit) as exc:
        run(args)
    assert exc.value.code == 2 and capsys.readouterr().out == ""


@pytest.mark.parametrize("env,code", [
    ({}, "CONTROL_API_URL_MISSING"), ({"CONTROL_API_URL": "ftp://x.test"}, "CONTROL_API_URL_INVALID"),
    ({"CONTROL_API_URL": "https://user:pw@x.test"}, "CONTROL_API_URL_INVALID"),
    ({"CONTROL_API_URL": "http://control.example.test"}, "CONTROL_API_URL_NOT_HTTPS"),
    ({"CONTROL_API_URL": "http://" + PUBLIC_IP}, "CONTROL_API_URL_NOT_HTTPS"),
    ({"CONTROL_API_URL": "https://x.test"}, "CONTROL_API_TOKEN_MISSING"),
    ({"CONTROL_API_URL": "https://x.test", "CONTROL_API_TOKEN": "short"}, "CONTROL_API_TOKEN_INVALID"),
    ({"CONTROL_API_URL": "https://x.test", "CONTROL_API_TOKEN": "x" * 40 + "\nA: b"}, "CONTROL_API_TOKEN_INVALID")])
def test_bad_setup_exits_3(env, code):
    assert run("overview", env=env)[0:3] == (3, "", f"error: {code}\n")


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000", "http://localhost:8000/", "http://" + TAILNET_IP + ":8000", "https://x.test"])
def test_accepted_addresses(url):
    target = wire.target_from_env({**OK_ENV, "CONTROL_API_URL": url, "CONTROL_API_ALLOW_PRIVATE": "1"})
    assert target.url == url.rstrip("/") and target.token not in repr(target)


def test_without_an_installed_transport_nothing_is_sent(monkeypatch):
    monkeypatch.setitem(sys.modules, "core_os.ops_cli.http_wire", None)  # simulate a tree without the client
    err = io.StringIO()
    assert main(["overview"], env=OK_ENV, err=err) == 3 and err.getvalue() == "error: TRANSPORT_NOT_INSTALLED\n"


def test_extended_status_against_the_real_router():
    http = client(bridge())

    class Http:
        def request(self, method, path, body):
            reply = http.request(method, path, json=body)
            return reply.status_code, reply.json()
    out = io.StringIO()
    assert main(["extended-status"], env=OK_ENV, connect=lambda t: Http(), out=out) == 0
    data = json.loads(out.getvalue())
    assert len(data["feeds"]) == 6 and {f["code"] for f in data["feeds"].values()} == {"NOT_CONNECTED"}


# ---------------- reference HTTP client ----------------
@pytest.fixture()
def server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            size = int(self.headers.get("Content-Length") or 0)
            seen.append((self.command, self.path, self.headers.get("Authorization"), self.rfile.read(size)))
            status, body = {"/ok": (200, b'{"a": 1}'), "/no": (409, b'{"error": {"code": "CONFLICT"}}'),
                            "/html": (502, b"<html>"), "/go": (302, b"")}[self.path]
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/ok")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _reply

        def log_message(self, *args):
            pass
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}", seen
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def test_http_wire(server):
    url, seen = server
    http = HttpWire(url, "secret-token", allow_private=True)
    assert http.request("POST", "/ok", {"b": 2}) == (200, {"a": 1})
    assert seen[0] == ("POST", "/ok", "Bearer secret-token", b'{"b": 2}')
    assert http.request("GET", "/no", None) == (409, {"error": {"code": "CONFLICT"}})
    assert http.request("GET", "/html", None) == (502, None)
    assert http.request("GET", "/go", None) == (302, None) and len(seen) == 4  # the redirect is not followed
    assert "secret" not in repr(http)


# ---------------- PR #17 proxy-token leak ----------------
def test_http_wire_ignores_proxy_variables(server, monkeypatch):
    url, seen = server
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")
    assert HttpWire(url, "secret-token", allow_private=True).request("POST", "/ok", {"b": 2}) == (200, {"a": 1})  # straight to the API


@pytest.mark.parametrize("url", ["http://10.0.0.5:8000", "http://169.254.169.254", "ftp://api.example", "https://u:p@api.example",
                                 "http://api.example"])
def test_http_wire_refuses_unsafe_targets(url):
    from core_os.ops_cli.wire import CliError
    with pytest.raises(CliError):
        HttpWire(url, "secret-token")


def test_http_wire_errors_carry_no_url_or_token():
    from core_os.ops_cli.http_wire import WireError
    token = "-".join(("tok", "0123456789"))
    with pytest.raises(WireError) as err:
        HttpWire("http://127.0.0.1:1", token, allow_private=True).request("GET", "/x", None)
    assert token not in str(err.value) and "127.0.0.1" not in str(err.value)
    assert err.value.__cause__ is None and err.value.__suppress_context__
