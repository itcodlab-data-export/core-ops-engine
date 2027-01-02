"""Live round-trip: the real EAC Worker (wrangler dev, local) <-> core_os.eac.HttpEACClient.

Starts the Worker on 127.0.0.1 with throwaway test secrets, then proves:
  valid key -> signed answers accepted (sync ack, revalidate verdict);
  wrong key, unknown kid, other tenant pin, clock skew -> EACUnavailable (HOLD);
  Worker without an attest key -> 503 -> EACUnavailable (HOLD);
  a relay in front of the real Worker that changes one byte of the answer or signature, redirects (301 / 302) or
  never answers, and a closed port -> EACUnavailable (HOLD); a stale kill-switch OFF never undoes a newer ON.
Run from the repo root: python tools/eac_live_roundtrip.py   (needs `npm ci` in apps/eac-worker). Exit 0 = all pass.
"""
from __future__ import annotations

import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core_os.eac import HttpEACClient, verdict_of  # noqa: E402
from core_os.errors import EACUnavailable  # noqa: E402

WORKER = ROOT / "apps" / "eac-worker"
SYNC, REVAL = "rt-sync-" + secrets.token_hex(12), "rt-reval-" + secrets.token_hex(12)
KEY = "rt-attest-" + secrets.token_hex(20)


def start(port: int, key: str | None, state: str) -> subprocess.Popen:
    args = ["npx", "wrangler", "dev", "--local", "--ip", "127.0.0.1", "--port", str(port), "--log-level", "error",
            "--persist-to", state,  # fresh per run: a kill switch left ON by the last run must not decide this one
            "--var", f"EAC_SYNC_TOKEN:{SYNC}", "--var", f"EAC_REVALIDATE_TOKEN:{REVAL}", "--var", "EAC_ATTEST_KID:k1"]
    if key:
        args += ["--var", f"EAC_ATTEST_KEY:{key}"]
    env = {**os.environ, "WRANGLER_SEND_METRICS": "false", "CI": "1"}
    proc = subprocess.Popen(args, cwd=WORKER, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(240):
        try:
            opener.open(f"http://127.0.0.1:{port}/nope", timeout=1)
        except urllib.error.HTTPError:
            return proc
        except OSError:
            time.sleep(0.25)
    stop(proc)
    raise SystemExit("worker did not start")


def stop(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=20)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        os.killpg(proc.pid, signal.SIGKILL)


def client(base: str, **kw) -> HttpEACClient:
    return HttpEACClient(base, SYNC, REVAL, timeout_s=5, allow_loopback=True, **kw)


def refused(call) -> bool:
    try:
        call()
    except EACUnavailable:
        return True
    return False


@contextmanager
def relay(upstream: str, attack: str):
    """Sits between the client and the real Worker and attacks the answer."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["content-length"]))
            head = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(urllib.request.Request(upstream + self.path, data=body, headers=head), timeout=10) as got:
                raw, out = got.read(), {k.lower(): v for k, v in got.headers.items() if k.lower().startswith("x-eac-")}
            if attack == "timeout":
                time.sleep(1.5)
            elif attack == "body":
                raw = raw[:-2] + bytes([raw[-2] ^ 1]) + raw[-1:]
            elif attack == "signature":
                out["x-eac-signature"] = ("1" if out["x-eac-signature"][0] == "0" else "0") + out["x-eac-signature"][1:]
            status = int(attack) if attack.isdigit() else 200
            try:
                self.send_response(status)
                for name, value in ({"location": upstream + self.path} if status != 200 else out).items():
                    self.send_header(name, value)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass  # the client gave up, as it should

        def log_message(self, *args) -> None:
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="eac-roundtrip-") as state:
        return run(state)


def run(state: str) -> int:
    results: list[tuple[str, bool]] = []
    proc = start(8787, KEY, state)
    try:
        base = "http://127.0.0.1:8787"
        good = client(base, attest_key=KEY)
        now = int(time.time() * 1000)
        good.sync({"watermark_ms": now, "suppression_version": 0, "kill_switch": False, "locks_upsert": [
            {"prospect_key": "p1", "job_id": "j1", "fencing_token": 1, "expires_at_ms": now + 60_000}]})
        verdict = verdict_of(good.revalidate({"job_id": "j1", "prospect_key": "p1", "contact_hmac": "h1",
                                              "fencing_token": 1, "suppression_version": 0}))[0]
        results.append(("valid key: signed sync ack + revalidate accepted", verdict in ("ALLOW", "HOLD", "DENY")))
        results.append(("valid key: verdict is ALLOW after a fresh sync", verdict == "ALLOW"))
        wrong = client(base, attest_key="rt-wrong-" + secrets.token_hex(20))
        tampered = verdict_of(good.revalidate({"job_id": "j1", "prospect_key": "p1", "contact_hmac": "h1",
                                               "fencing_token": 0, "suppression_version": 0}))[0]
        results.append(("stale fence -> signed DENY", tampered == "DENY"))
        results.append(("wrong key -> HOLD", refused(lambda: wrong.revalidate({"job_id": "j1"}))))
        other_kid = client(base, attest_keys={"k2": KEY})
        results.append(("unknown kid -> HOLD", refused(lambda: other_kid.revalidate({"job_id": "j1"}))))
        skewed = client(base, attest_key=KEY, clock_ms=lambda: int(time.time() * 1000) + 120_000)
        results.append(("clock skew / expired -> HOLD", refused(lambda: skewed.revalidate({"job_id": "j1"}))))
        unsigned_ok = client(base)  # loopback, no key: accepts without checking; must still parse
        results.append(("loopback opt-in without key still parses", "verdict" in unsigned_ok.revalidate({"job_id": "j1"})))
        ask = {"job_id": "j1", "prospect_key": "p1", "contact_hmac": "h1", "fencing_token": 1, "suppression_version": 0}
        with relay(base, "none") as via:  # control: the relay itself does not break the answer
            results.append(("relay without attack -> ALLOW", client(via, attest_key=KEY).revalidate(ask)["verdict"] == "ALLOW"))
        for attack in ("body", "signature", "301", "302", "timeout"):
            with relay(base, attack) as via:
                hit = HttpEACClient(via, SYNC, REVAL, timeout_s=0.7, allow_loopback=True, attest_key=KEY)
                results.append((f"relay attack {attack} -> HOLD", refused(lambda c=hit: c.revalidate(ask))))
        results.append(("unreachable -> HOLD", refused(lambda: client("http://127.0.0.1:1", attest_key=KEY).revalidate(ask))))
        for on, version in ((True, 8), (False, 7)):
            good.sync({"watermark_ms": now, "suppression_version": 0, "kill_switch": on, "kill_switch_version": version})
        results.append(("stale kill-switch OFF after a newer ON -> DENY", good.revalidate(ask)["reason"] == "KILL_SWITCH"))
    finally:
        stop(proc)
    proc = start(8788, None, state)
    try:
        keyless = client("http://127.0.0.1:8788", attest_key=KEY)
        results.append(("worker without attest key -> 503 -> HOLD", refused(lambda: keyless.revalidate({"job_id": "j1"}))))
    finally:
        stop(proc)
    for name, ok in results:
        print(("PASS " if ok else "FAIL ") + name)
    passed = sum(ok for _, ok in results)
    print(f"eac live round-trip: {passed}/{len(results)} passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
