"""Gate 2, authority: only a fresh, signed EAC answer may say ALLOW. Each attack ends in HOLD with nothing sent."""
from __future__ import annotations

import ast
import json
import time
from pathlib import Path

import pytest

from core_os import eac_attest, outbox
from core_os.eac import EACConfigError, HttpEACClient, InMemoryEAC, apply_sync, EACState
from core_os.kv_cache_writer.snapshot_schema import decode
from tests import helpers

from .support import http_server

ROOT = Path(__file__).resolve().parents[2]
SYNC, REVAL = "p2-sync-token-000000", "p2-reval-token-000000"
KEY, OTHER = "p2-attest-" + "k" * 40, "p2-wrong-" + "w" * 40


class Worker:
    """A loopback stand-in for the EAC Worker: same decisions, same signature format, plus one attack at a time.
    tools/eac_live_roundtrip.py runs the same attacks against the real Worker."""

    def __init__(self, attack: str | None) -> None:
        self.core, self.attack, self.elsewhere = InMemoryEAC(), attack, "http://127.0.0.1:1"

    def __call__(self, method, path, headers, body):
        if path == "/sync":
            self.core.sync(json.loads(body))
            answer = {"ok": True}
        else:
            answer = self.core.revalidate(json.loads(body))
        attack = self.attack if path == "/revalidate" else None
        if attack == "worker has no key":
            return 503, {}, b'{"error":"not_configured"}'
        if attack and attack.startswith("redirect"):
            return int(attack[-3:]), {"location": self.elsewhere + path}, b""
        if attack == "timeout":
            time.sleep(0.6)
        now = int(time.time() * 1000) + {"expired": -45_000, "from the future": 120_000}.get(attack, 0)
        raw, kid = json.dumps(answer).encode(), "k9" if attack == "unknown kid" else "k1"
        sig = eac_attest.sign(OTHER if attack == "wrong key" else KEY, kid, path, headers["x-eac-nonce"], headers["x-eac-tenant"],
                              now, now + 30_000, eac_attest.decision_of(path, answer), body, raw)
        if attack == "body changed":
            raw = raw.replace(b"OK", b"Ok")
        if attack == "signature changed":
            sig = ("0" if sig[0] != "0" else "1") + sig[1:]
        out = {"x-eac-kid": kid, "x-eac-issued-at": str(now), "x-eac-expires-at": str(now + 30_000), "x-eac-signature": sig}
        return 200, {} if attack == "unsigned" else out, raw


def client(base, **kw):
    return HttpEACClient(base, SYNC, REVAL, timeout_s=0.3, allow_loopback=True, **{"attest_key": KEY, **kw})


def run(rig, attack):
    worker = Worker(attack)
    with http_server(worker) as (base, seen), http_server(lambda *a: (200, {}, b'{"verdict":"ALLOW","reason":"OK"}')) as (evil, stolen):
        worker.elsewhere = evil
        upe, job = rig.upe(eac=client(base)), rig.job()
        permit = upe.authorize(job).permit
        result = upe.dispatch(job, permit, rig.provider)
    assert "/revalidate" in [p for p, _ in seen] and stolen == []
    return result


def test_a_valid_signature_allows(rig):
    assert run(rig, None).status == "ACCEPTED" and len(rig.provider.sent) == 1


@pytest.mark.parametrize("attack", ["worker has no key", "wrong key", "unknown kid", "expired", "from the future", "body changed",
                                    "signature changed", "unsigned", "redirect 301", "redirect 302", "redirect 307", "timeout"])
def test_each_eac_attack_holds(rig, attack):
    result = run(rig, attack)
    assert (result.status, result.reason) == ("HOLD", "EAC_UNAVAILABLE")
    assert rig.provider.sent == [] and rig.state() == "HELD"


def test_an_unreachable_eac_holds(rig):
    upe, job = rig.upe(eac=client("http://127.0.0.1:1")), rig.job()
    permit = upe.authorize(job).permit
    assert upe.dispatch(job, permit, rig.provider).reason == "EAC_UNAVAILABLE" and rig.provider.sent == []


@pytest.mark.parametrize("env", [{}, {"EAC_ATTEST_KEY": KEY}, {"EAC_ALLOWED_ORIGINS": "https://eac.example"}])
def test_a_remote_eac_without_key_or_allowlist_is_never_asked(rig, monkeypatch, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    remote = HttpEACClient("https://eac.example", SYNC, REVAL)
    with pytest.raises(EACConfigError):
        remote.revalidate({"job_id": "j"})
    upe, job = rig.upe(eac=remote), rig.job()
    permit = upe.authorize(job).permit
    assert upe.dispatch(job, permit, rig.provider).reason == "EAC_UNAVAILABLE" and rig.provider.sent == []


def test_a_recorded_allow_cannot_be_replayed():
    """An ALLOW captured for one request is not valid for the next one: the nonce differs."""
    worker, recorded = Worker(None), []

    def replay(*request):
        if not recorded:
            recorded.append(worker(*request))
        return recorded[0]
    with http_server(replay) as (base, _):
        c = client(base)
        assert "verdict" in c.revalidate({"job_id": "j"})
        with pytest.raises(Exception, match="not signed by the EAC"):
            c.revalidate({"job_id": "j"})


# ---------------- KV has no authority ----------------
POISON = [b'{"kill_switch": false, "verdict": "ALLOW", "allow": true}', b'{"route": "overview", "verdict": "ALLOW"}', b"ALLOW", b"\x00", b""]
SENDER = ["upe", "shield", "safety_guard", "mbc", "eac", "eac_attest", "outbox", "db", "pause_enforcement/dispatch_guard_hook",
          "pause_enforcement/pause_gate", "pause_enforcement/pause_source", "pause_enforcement/event_sink"]


@pytest.mark.parametrize("value", POISON)
@pytest.mark.parametrize("block", ["kill switch", "eac hold"])
def test_poisoned_cache_entries_cannot_lift_a_block(rig, value, block):
    """Every ui:* entry says "go"; the switch or the EAC says no. The job stays held, and the poison is not a snapshot."""
    kv = {f"ui:{route}": value for route in ("overview", "gates", "ops")}
    upe, job = rig.upe(), rig.job()
    permit = upe.authorize(job).permit
    if block == "kill switch":
        rig.sql("UPDATE control_kill_switch SET engaged = TRUE")
    else:
        rig.eac.fault = "unreachable"
    assert upe.dispatch(job, permit, rig.provider).status == "HOLD" and rig.provider.sent == []
    for raw in kv.values():
        with pytest.raises(Exception):
            decode(raw)


def test_no_module_of_the_sender_can_read_the_cache():
    for name in SENDER:
        tree = ast.parse((ROOT / "core_os" / f"{name}.py").read_text(encoding="utf-8"))
        imported = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        imported |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not [m for m in imported if "kv" in m.lower()], name
    assert "[[kv_namespaces]]" not in (ROOT / "apps/eac-worker/wrangler.toml").read_text(encoding="utf-8")


# ---------------- kill-switch order on the way to the EAC ----------------
def push(**kw):
    return {"watermark_ms": 1, "suppression_version": 0, **kw}


def test_switch_goes_on_and_off_in_order(rig):
    for on in (True, False, True):
        outbox.set_kill_switch(rig.db, on)
        outbox.run_once(rig.db, rig.eac)
        assert rig.eac.state.kill_switch is on


def test_a_late_off_from_a_slow_dispatcher_cannot_undo_a_newer_on(rig):
    """Every authorize() runs the outbox, so pushes overlap. A slow one still carries the older OFF."""
    class Slow(InMemoryEAC):
        held: list = []

        def sync(self, payload):
            self.held.append(payload)
    outbox.set_kill_switch(rig.db, False)
    outbox.run_once(rig.db, Slow())           # read OFF, its push is stuck in the network
    outbox.set_kill_switch(rig.db, True)
    outbox.run_once(rig.db, rig.eac)
    assert rig.eac.state.kill_switch is True
    rig.eac.sync(Slow.held[0])                # the stuck push arrives last
    assert rig.eac.state.kill_switch is True


def test_requeueing_an_old_off_from_the_dead_letter_queue_cannot_undo_a_newer_on(rig):
    stale = outbox.set_kill_switch(rig.db, False)
    rig.eac.fault = "unreachable"
    for _ in range(5):
        outbox.run_once(rig.db, rig.eac)
    rig.eac.fault = None
    outbox.set_kill_switch(rig.db, True)
    outbox.run_once(rig.db, rig.eac)
    assert outbox.requeue_dlq(rig.db, stale) is True
    outbox.run_once(rig.db, rig.eac)
    assert rig.eac.state.kill_switch is True


@pytest.mark.parametrize("value", [None, 0, 1, "false", "off", [], {}])
def test_an_unclear_switch_value_changes_nothing(value):
    state = EACState(kill_switch=True)
    apply_sync(state, push(kill_switch=value))
    assert state.kill_switch is True


@pytest.mark.parametrize("version", ["9", 9.5, True, None, -1])
def test_a_malformed_switch_version_is_refused(version):
    state = EACState(kill_switch=True)
    with pytest.raises(ValueError):
        apply_sync(state, push(kill_switch=False, kill_switch_version=version))
    assert state.kill_switch is True


def test_the_worker_signs_what_this_client_expects():
    """Both sides are replayed against the same contract file; the new ordering cases must stay in it."""
    names = [c["name"] for c in json.loads((ROOT / "contracts/eac_contract.json").read_text(encoding="utf-8"))["sync"]]
    assert {"stale_kill_switch_off_is_ignored", "newer_kill_switch_off_applies"} <= set(names)
    assert helpers.GOOD_MESSAGE  # the contract replay itself runs in test_core005 and in the Worker's vitest suite
