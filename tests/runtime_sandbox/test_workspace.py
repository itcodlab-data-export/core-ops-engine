"""CORE-015: ephemeral workspace lifecycle, secure wipe, bundle decrypt / persist."""
from __future__ import annotations

import io
import json
import logging
import os
import stat

import pytest

from core_os import secret_broker as sb
from core_os.errors import SecretBrokerError
from core_os.runtime.sandbox import (EphemeralWorkspace, SandboxError, SandboxWipeError, open_bundle,
                                     run_in_sandbox, secure_wipe)
from core_os.runtime.sandbox import workspace as ws_mod

from .helpers import make_ring

BRANCH, ACCOUNT = "branch-a", "acct-1"


def _bundle(ring, account=ACCOUNT, **extra):
    data = {"account_id": account, "access_token": "tok-" + os.urandom(12).hex(), **extra}
    return data, sb.encrypt(ring, BRANCH, account, json.dumps(data).encode())


def test_workspace_is_private_and_wiped_after_success(tmp_path):
    ring = make_ring()
    data, env = _bundle(ring)
    seen = {}

    def task(ws, bundle):
        seen["path"] = ws
        seen["mode"] = stat.S_IMODE(os.lstat(ws).st_mode)
        seen["bundle"] = bundle
        (ws / "scratch.txt").write_text("work")
        return "ok", None

    res = run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, base_dir=tmp_path)
    assert res.value == "ok" and res.changed is False and res.envelope == env
    assert seen["mode"] == 0o700
    assert seen["path"].parent == tmp_path and seen["path"].name.startswith("coreos-sbx-")
    assert seen["bundle"] == data
    assert not seen["path"].exists() and list(tmp_path.iterdir()) == []


def test_crash_inside_sandbox_still_wipes_tmp(tmp_path):
    ring = make_ring()
    _, env = _bundle(ring)
    persisted, seen = [], {}

    def task(ws, bundle):
        seen["path"] = ws
        (ws / "deep" / "deeper").mkdir(parents=True)
        (ws / "deep" / "deeper" / "cookie.bin").write_bytes(b"x" * 100_000)
        raise RuntimeError("boom mid-task")

    with pytest.raises(RuntimeError, match="boom"):
        run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, persist=persisted.append, base_dir=tmp_path)
    assert not seen["path"].exists() and list(tmp_path.iterdir()) == []
    assert persisted == []


def test_keyboard_interrupt_inside_sandbox_still_wipes(tmp_path):
    ring = make_ring()
    _, env = _bundle(ring)

    def task(ws, bundle):
        (ws / "f").write_text("x")
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, base_dir=tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_updated_bundle_is_resealed_and_persisted(tmp_path):
    ring = make_ring()
    data, env = _bundle(ring)
    persisted = []

    def task(ws, bundle):
        return 42, {**bundle, "access_token": "tok-refreshed-" + os.urandom(8).hex()}

    res = run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, persist=persisted.append, base_dir=tmp_path)
    assert res.changed and res.value == 42 and persisted == [res.envelope] and res.envelope != env
    back = json.loads(sb.decrypt(ring, BRANCH, ACCOUNT, res.envelope))
    assert back["access_token"].startswith("tok-refreshed-") and back["account_id"] == ACCOUNT
    with pytest.raises(SecretBrokerError):  # sealed to this account only
        sb.decrypt(ring, BRANCH, "acct-2", res.envelope)
    assert list(tmp_path.iterdir()) == []


def test_wrong_scope_envelope_fails_and_wipes(tmp_path):
    ring = make_ring()
    _, other = _bundle(ring, account="acct-2")
    called = []
    with pytest.raises(SecretBrokerError):
        run_in_sandbox(ring, BRANCH, ACCOUNT, other, lambda ws, b: called.append(1), base_dir=tmp_path)
    assert called == [] and list(tmp_path.iterdir()) == []


def test_bundle_claiming_other_account_is_rejected(tmp_path):
    ring = make_ring()
    env = sb.encrypt(ring, BRANCH, ACCOUNT, json.dumps({"account_id": "acct-2"}).encode())
    with pytest.raises(SandboxError, match="another account"):
        run_in_sandbox(ring, BRANCH, ACCOUNT, env, lambda ws, b: ("x", None), base_dir=tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("updated", [{"account_id": "acct-2"}, ["not", "a", "dict"]])
def test_updated_bundle_must_stay_same_account(tmp_path, updated):
    ring = make_ring()
    _, env = _bundle(ring)
    persisted = []
    with pytest.raises(SandboxError, match="same account"):
        run_in_sandbox(ring, BRANCH, ACCOUNT, env, lambda ws, b: (1, updated), persist=persisted.append,
                       base_dir=tmp_path)
    assert persisted == [] and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("payload", [b"not json", b"[1, 2]"])
def test_bad_bundle_shape_is_rejected(payload):
    ring = make_ring()
    env = sb.encrypt(ring, BRANCH, ACCOUNT, payload)
    with pytest.raises(SandboxError):
        open_bundle(ring, BRANCH, ACCOUNT, env)


def test_preflight_failure_creates_nothing(tmp_path):
    ring = make_ring()
    _, env = _bundle(ring)
    called = []

    def preflight():
        raise SandboxError("preflight refused")

    with pytest.raises(SandboxError, match="preflight"):
        run_in_sandbox(ring, BRANCH, ACCOUNT, env, lambda ws, b: called.append(1), preflight=preflight,
                       base_dir=tmp_path)
    assert called == [] and list(tmp_path.iterdir()) == []


def test_bundle_secrets_never_reach_logs(tmp_path):
    ring = make_ring()
    data, env = _bundle(ring, refresh_token="rt-" + os.urandom(12).hex())
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(sb.RedactingFilter())
    log = logging.getLogger("test.runtime_sandbox.redact")
    log.addHandler(handler)
    log.propagate = False
    try:
        def task(ws, bundle):
            log.warning("token=%s refresh=%s", bundle["access_token"], bundle["refresh_token"])
            return None, None

        run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, base_dir=tmp_path)
    finally:
        log.removeHandler(handler)
    out = stream.getvalue()
    assert data["access_token"] not in out and data["refresh_token"] not in out
    assert out.count("[REDACTED]") == 2


def test_secure_wipe_handles_readonly_and_links_without_touching_outside(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "keep.txt"
    target.write_text("must survive")
    hard_src = outside / "hard.txt"
    hard_src.write_text("hard survives")
    with EphemeralWorkspace(tmp_path) as ws:
        sub = ws / "ro_dir"
        sub.mkdir()
        (sub / "ro_file").write_text("secret")
        os.chmod(sub / "ro_file", 0o400)
        os.chmod(sub, 0o500)
        os.symlink(target, ws / "link_to_outside")
        os.symlink(outside, ws / "dirlink_to_outside")
        os.link(hard_src, ws / "hardlink")
        path = ws
    assert not path.exists()
    assert target.read_text() == "must survive" and hard_src.read_text() == "hard survives"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["outside"]


def test_overwrite_zeroes_file_contents(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(os.urandom(200_000))
    ws_mod._overwrite(str(f))
    assert f.read_bytes() == b"\0" * 200_000


def test_secure_wipe_missing_path_is_noop(tmp_path):
    secure_wipe(tmp_path / "never-created")


def test_wipe_failure_raises(tmp_path, monkeypatch):
    stuck = tmp_path / "stuck"
    stuck.mkdir()
    monkeypatch.setattr(ws_mod.os, "rmdir", lambda p: (_ for _ in ()).throw(OSError("busy")))
    monkeypatch.setattr(ws_mod.shutil, "rmtree", lambda p, ignore_errors=False: None)
    with pytest.raises(SandboxWipeError):
        secure_wipe(stuck)


def test_non_private_workspace_is_refused_and_wiped(tmp_path, monkeypatch):
    monkeypatch.setattr(ws_mod.stat, "S_IMODE", lambda mode: 0o755)
    with pytest.raises(SandboxError, match="0700"):
        with EphemeralWorkspace(tmp_path):
            pass
    assert list(tmp_path.iterdir()) == []


def test_each_run_gets_a_fresh_workspace(tmp_path):
    ring = make_ring()
    _, env = _bundle(ring)
    paths = []

    def task(ws, bundle):
        assert list(ws.iterdir()) == []  # nothing left over from an earlier run
        (ws / "state").write_text("run")
        paths.append(ws)
        return None, None

    run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, base_dir=tmp_path)
    run_in_sandbox(ring, BRANCH, ACCOUNT, env, task, base_dir=tmp_path)
    assert paths[0] != paths[1] and list(tmp_path.iterdir()) == []
